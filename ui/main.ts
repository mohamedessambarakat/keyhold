import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "./styles.css";
import {
  Bot,
  Settings,
  Copy,
  Dices,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Pencil,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
} from "lucide";
import { api, errorText, type CopyField, type Detection, type Item, type ItemSummary } from "./api";
import { loadStatus, pendingCount, renderAgentScreen, renderFillPrompts } from "./agents";
import { busy, button, clearToasts, dismissToast, h, icon, toast } from "./dom";
import { renderSettings } from "./settings";

const root = document.getElementById("app")!;

let items: ItemSummary[] = [];
let selectedId: string | null = null;
let query = "";
let codeTimer: number | undefined;
let view: "items" | "agent" | "settings" = "items";

/** What the login form holds, so leaving it never loses what was typed. */
interface Draft {
  title: string;
  username: string;
  password: string;
  url: string;
  totp: string;
  notes: string;
}
const NEW = "new";
/** Unsaved form contents per login id (or NEW). Memory only and cleared on lock:
 * drafts hold secrets, so they never go to disk. */
const drafts = new Map<string, Draft>();
/** The form on screen, if any: its draft key and whether it differs from what's saved. */
let openForm: { key: string; dirty: () => boolean } | null = null;

// ---------- screens ----------

async function start() {
  await api.onLocked(() => {
    if (document.querySelector(".app")) showLock(true);
  });
  await api.onAgentChanged(async () => {
    if (!document.querySelector(".app")) return;
    renderFillPrompts(await loadStatus());
    renderAgentBadge();
    // Don't yank a half-filled form out from under the user.
    if (view === "agent" && !document.activeElement?.closest("form")) void showAgent();
  });
  const status = await api.status();
  if (status.unlocked) await showApp();
  else showLock(status.exists);
  reportActivity();
}

function showLock(exists: boolean) {
  stopCode();
  clearToasts();
  renderFillPrompts(null);
  view = "items";
  drafts.clear();
  openForm = null;
  items = [];
  selectedId = null;
  query = "";

  const creating = !exists;
  const pw = h("input", {
    type: "password",
    id: "pw",
    autocomplete: exists ? "current-password" : "new-password",
    required: true,
  });
  const confirm = creating
    ? h("input", { type: "password", id: "pw2", autocomplete: "new-password", required: true })
    : null;
  const error = h("p", { class: "form-error", role: "alert" });
  const submit = button({
    label: creating ? "Create vault" : "Unlock",
    variant: "primary",
    type: "submit",
  });

  const form = h(
    "form",
    { class: "lock-card", novalidate: true },
    h("div", { class: "lock-mark" }, icon(KeyRound, 22)),
    h("h1", {}, creating ? "Create your vault" : "Unlock Keyhold"),
    h(
      "p",
      { class: "muted" },
      creating
        ? "Choose a master password. It's the only key to your vault and can't be recovered, so write it down somewhere safe."
        : "Enter your master password.",
    ),
    h("label", { class: "field" }, h("span", {}, "Master password"), pw),
    confirm && h("label", { class: "field" }, h("span", {}, "Type it again"), confirm),
    error,
    submit,
  );

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    error.textContent = "";
    if (creating) {
      if ([...pw.value].length < 10) return void (error.textContent = "Use at least 10 characters.");
      if (pw.value !== confirm!.value) return void (error.textContent = "The two passwords don't match.");
    } else if (!pw.value) {
      return void (error.textContent = "Enter your master password.");
    }
    try {
      await busy(submit, () => (creating ? api.createVault(pw.value) : api.unlock(pw.value)));
      pw.value = "";
      if (confirm) confirm.value = "";
      await showApp();
    } catch (err) {
      error.textContent = errorText(err);
      pw.select();
    }
  });

  root.replaceChildren(h("div", { class: "lock-screen" }, form, h("p", { class: "byline" }, "by essam")));
  pw.focus();
}

async function showApp() {
  root.replaceChildren(
    h(
      "div",
      { class: "app" },
      h(
        "aside",
        { class: "sidebar" },
        h(
          "div",
          { class: "sidebar-head" },
          h(
            "div",
            { class: "brand" },
            icon(KeyRound, 16),
            h("span", {}, "Keyhold"),
            h("button", { type: "button", class: "update-pill", id: "update-pill", hidden: true, onclick: () => showSettings() }),
          ),
          button({ label: "New login (Ctrl+N)", icon: Plus, iconOnly: true, onClick: () => showForm(null) }),
        ),
        h(
          "label",
          { class: "search" },
          icon(Search, 15),
          h("input", {
            type: "search",
            id: "search",
            placeholder: "Search logins",
            "aria-label": "Search logins",
            oninput: (e: Event) => {
              query = (e.target as HTMLInputElement).value;
              renderList();
            },
            onkeydown: (e: Event) => {
              const k = e as KeyboardEvent;
              if (k.key === "ArrowDown") {
                k.preventDefault();
                (document.querySelector(".list-item") as HTMLElement | null)?.focus();
              }
            },
          }),
        ),
        h("ul", { class: "list", id: "list", "aria-label": "Logins" }),
        h(
          "div",
          { class: "sidebar-foot" },
          h(
            "button",
            { type: "button", class: "list-item agent-nav", id: "agent-nav", onclick: () => void showAgent() },
            h("span", { class: "agent-nav-icon" }, icon(Bot, 16)),
            h("span", { class: "list-title" }, "Agent access"),
            h("span", { class: "nav-badge", id: "agent-badge", hidden: true }),
          ),
          h(
            "div",
            { class: "lock-row" },
            button({ label: "Lock", icon: Lock, onClick: () => void api.lock() }),
            h(
              "div",
              { class: "lock-row-end" },
              h("kbd", {}, "Ctrl L"),
              (() => {
                const b = button({ label: "Settings", icon: Settings, iconOnly: true, onClick: () => showSettings() });
                b.id = "settings-nav";
                return b;
              })(),
            ),
          ),
        ),
      ),
      h("main", { class: "pane", id: "pane" }),
    ),
  );
  await refreshList();
  renderFillPrompts(await loadStatus());
  renderAgentBadge();
  void api.checkUpdate().then((u) => {
    const pill = document.getElementById("update-pill");
    if (pill && u.available) {
      pill.hidden = false;
      pill.textContent = `Update to ${u.available}`;
    }
  }).catch(() => {});
  if (pendingCount()) await showAgent();
  else if (items.length) await select(items[0].id);
  else renderEmpty();
}

const NEW_DRAFT_KEPT = "Kept your new login as a draft. Press + to finish it.";
const EDIT_DRAFT_KEPT = "Kept your unsaved changes. Open the login to finish them.";

/** `showing` is the login about to be shown, if any: going back to the login being edited
 * needs no toast, since its unsaved-changes bar is right there. */
function setView(v: "items" | "agent" | "settings", showing?: string) {
  // Every screen change goes through here, so this is where leaving the form is noticed.
  if (openForm?.dirty() && openForm.key !== showing) {
    toast(openForm.key === NEW ? NEW_DRAFT_KEPT : EDIT_DRAFT_KEPT);
  }
  openForm = null;
  // A new screen starts at its top (where Agent access shows requests waiting for approval);
  // a refresh of the same screen keeps its place.
  if (v !== view || v === "items") document.getElementById("pane")?.scrollTo(0, 0);
  view = v;
  document.getElementById("agent-nav")?.setAttribute("aria-current", String(v === "agent"));
  document.getElementById("settings-nav")?.setAttribute("aria-current", String(v === "settings"));
}

function showSettings() {
  stopCode();
  selectedId = null;
  setView("settings");
  renderList();
  renderSettings(pane(), refreshList);
}

function renderAgentBadge() {
  const badge = document.getElementById("agent-badge");
  if (!badge) return;
  const n = pendingCount();
  badge.hidden = n === 0;
  badge.textContent = String(n);
  badge.setAttribute("aria-label", `${n} waiting for approval`);
}

async function showAgent() {
  stopCode();
  selectedId = null;
  setView("agent");
  renderList();
  await renderAgentScreen({ pane: pane(), items, refresh: () => void showAgent() });
  renderAgentBadge();
}

// ---------- list ----------

async function refreshList() {
  try {
    items = await api.listItems();
  } catch (err) {
    toast(errorText(err), { tone: "error" });
  }
  renderList();
}

function visibleItems(): ItemSummary[] {
  const q = query.trim().toLowerCase();
  if (!q) return items;
  return items.filter((i) => [i.title, i.username, i.url].some((s) => s.toLowerCase().includes(q)));
}

function avatar(title: string, big = false) {
  return h(
    "span",
    { class: big ? "avatar avatar-lg" : "avatar", "aria-hidden": "true" },
    (title.trim()[0] ?? "?").toUpperCase(),
  );
}

function renderList() {
  const list = document.getElementById("list");
  if (!list) return;
  const shown = visibleItems();
  if (!shown.length) {
    list.replaceChildren(
      h(
        "li",
        { class: "list-empty" },
        items.length ? `No logins match "${query.trim()}".` : "Your logins will show up here.",
      ),
    );
    return;
  }
  list.replaceChildren(
    ...shown.map((i) =>
      h(
        "li",
        {},
        h(
          "button",
          {
            type: "button",
            class: "list-item",
            "aria-current": i.id === selectedId ? "true" : undefined,
            onclick: () => select(i.id),
            onkeydown: (e: Event) => moveFocus(e as KeyboardEvent),
          },
          avatar(i.title),
          h(
            "span",
            { class: "list-text" },
            h("span", { class: "list-title" }, i.title),
            i.username || i.url ? h("span", { class: "list-sub" }, i.username || i.url) : null,
          ),
          i.hasTotp ? h("span", { class: "list-badge", title: "Has 2FA code" }, icon(ShieldCheck, 14)) : null,
        ),
      ),
    ),
  );
}

function moveFocus(e: KeyboardEvent) {
  if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
  e.preventDefault();
  const buttons = [...document.querySelectorAll<HTMLElement>(".list-item")];
  const i = buttons.indexOf(e.currentTarget as HTMLElement);
  const next = buttons[i + (e.key === "ArrowDown" ? 1 : -1)];
  if (next) next.focus();
  else if (e.key === "ArrowUp") document.getElementById("search")?.focus();
}

async function select(id: string) {
  selectedId = id;
  setView("items", id);
  renderList();
  try {
    showDetail(await api.getItem(id));
  } catch (err) {
    toast(errorText(err), { tone: "error" });
  }
}

// ---------- detail ----------

function pane() {
  return document.getElementById("pane")!;
}

function renderEmpty() {
  stopCode();
  selectedId = null;
  setView("items");
  renderList();
  pane().replaceChildren(
    h(
      "div",
      { class: "empty" },
      h("div", { class: "lock-mark" }, icon(KeyRound, 22)),
      h("h2", {}, "No logins yet"),
      h(
        "p",
        { class: "muted" },
        "Save a login with its password and 2FA key, and Keyhold keeps the codes ready to copy.",
      ),
      h(
        "div",
        { class: "empty-actions" },
        button({ label: "Add your first login", icon: Plus, variant: "primary", onClick: () => showForm(null) }),
        button({
          label: "Import from another password manager",
          onClick: () => {
            showSettings();
            document.getElementById("import")?.scrollIntoView({ block: "center" });
          },
        }),
      ),
    ),
  );
}

function copyButton(id: string, field: CopyField, what: string) {
  const btn = button({ label: `Copy ${what}`, icon: Copy, iconOnly: true });
  btn.addEventListener("click", () =>
    busy(btn, async () => {
      try {
        await api.copyField(id, field);
        toast(`Copied ${what}. Clears in 30 seconds.`);
      } catch (err) {
        toast(errorText(err), { tone: "error" });
      }
    }),
  );
  return btn;
}

function row(label: string, value: Node, ...actions: Node[]) {
  return h(
    "div",
    { class: "row" },
    h("span", { class: "row-label" }, label),
    h("div", { class: "row-value" }, value),
    h("div", { class: "row-actions" }, ...actions),
  );
}

const MASK = "••••••••••••";

function showDetail(item: Item) {
  stopCode();
  const rows: Node[] = [];

  if (item.username) {
    rows.push(row("Username", h("span", {}, item.username), copyButton(item.id, "username", "username")));
  }
  if (item.password) {
    const value = h("span", { class: "mono masked" }, MASK);
    const toggle = button({ label: "Show password", icon: Eye, iconOnly: true });
    toggle.addEventListener("click", () => {
      const show = value.classList.contains("masked");
      value.textContent = show ? item.password : MASK;
      value.classList.toggle("masked", !show);
      toggle.replaceChildren(icon(show ? EyeOff : Eye));
      toggle.setAttribute("aria-label", show ? "Hide password" : "Show password");
      toggle.title = show ? "Hide password" : "Show password";
    });
    rows.push(row("Password", value, toggle, copyButton(item.id, "password", "password")));
  }
  if (item.totp) {
    const code = h("span", { class: "code" }, "––– –––");
    const ring = h("span", { class: "ring", "aria-hidden": "true" });
    const secs = h("span", { class: "ring-secs" });
    rows.push(
      row(
        "One-time code",
        h("span", { class: "code-wrap" }, code, h("span", { class: "ring-wrap", title: "Seconds left" }, ring, secs)),
        copyButton(item.id, "totp", "code"),
      ),
    );
    const tick = async () => {
      try {
        const c = await api.totpCode(item.id);
        const half = Math.ceil(c.code.length / 2);
        code.textContent = `${c.code.slice(0, half)} ${c.code.slice(half)}`;
        ring.style.setProperty("--p", String(c.remaining / c.period));
        ring.classList.toggle("is-low", c.remaining <= 5);
        secs.textContent = String(c.remaining);
      } catch {
        stopCode();
      }
    };
    void tick();
    codeTimer = window.setInterval(tick, 1000);
  }
  if (item.url) rows.push(row("Website", h("span", { class: "url" }, item.url)));
  const agentRow = row("Agents", h("span", { class: "muted" }, ""));
  agentRow.hidden = true;
  rows.push(agentRow);
  void api.itemSharing(item.id).then((s) => {
    if (!s) return;
    const value = agentRow.querySelector(".row-value")!;
    value.replaceChildren(
      s.paused
        ? h("span", { class: "warning-text" }, `Paused after a leak check. Review it under Agent access.`)
        : s.website
          ? h("span", {}, "Can log in to ", h("strong", {}, s.host), h("span", { class: "muted" }, " through Keyhold"))
          : h("span", {}, "Can use it as ", h("span", { class: "mono grant-name" }, s.name), h("span", { class: "muted" }, ` · only with ${s.host}`)),
    );
    agentRow.hidden = false;
  }).catch(() => {
    // Locked meanwhile: the lock screen replaces this view anyway.
  });

  pane().replaceChildren(
    h(
      "article",
      { class: "detail" },
      h(
        "header",
        { class: "detail-head" },
        avatar(item.title, true),
        h(
          "div",
          { class: "detail-title" },
          h("h1", {}, item.title),
          item.url ? h("p", { class: "muted" }, hostOf(item.url)) : null,
        ),
        h(
          "div",
          { class: "detail-actions" },
          button({ label: "Edit", icon: Pencil, onClick: () => showForm(item) }),
          button({
            label: `Delete ${item.title}`,
            icon: Trash2,
            iconOnly: true,
            variant: "danger",
            onClick: () => void remove(item),
          }),
        ),
      ),
      drafts.has(item.id)
        ? h(
            "div",
            { class: "draft-note", role: "status" },
            h("span", {}, "You have unsaved changes to this login."),
            h(
              "div",
              { class: "draft-actions" },
              button({ label: "Continue editing", icon: Pencil, variant: "primary", onClick: () => showForm(item) }),
              button({
                label: "Discard",
                onClick: () => {
                  drafts.delete(item.id);
                  showDetail(item);
                },
              }),
            ),
          )
        : null,
      rows.length
        ? h("section", { class: "card" }, ...rows)
        : h("p", { class: "muted" }, "Nothing saved for this login yet."),
      item.notes ? h("section", { class: "notes" }, h("h2", {}, "Notes"), h("p", {}, item.notes)) : null,
      h("p", { class: "stamp" }, `Edited ${new Date(item.updatedAt * 1000).toLocaleString()}`),
    ),
  );
}

function hostOf(url: string) {
  try {
    return new URL(url.includes("://") ? url : `https://${url}`).hostname;
  } catch {
    return url;
  }
}

function stopCode() {
  if (codeTimer !== undefined) window.clearInterval(codeTimer);
  codeTimer = undefined;
}

async function remove(item: Item) {
  // Its unsaved changes go with it (Undo restores the saved login, not the draft).
  drafts.delete(item.id);
  const index = visibleItems().findIndex((i) => i.id === item.id);
  try {
    await api.deleteItem(item.id);
  } catch (err) {
    return toast(errorText(err), { tone: "error" });
  }
  await refreshList();
  const shown = visibleItems();
  const next = shown[Math.min(index, shown.length - 1)];
  if (next) await select(next.id);
  else renderEmpty();
  toast(`Deleted ${item.title}.`, {
    ms: 8000,
    action: {
      label: "Undo",
      run: async () => {
        try {
          await api.restoreItem(item);
          await refreshList();
          await select(item.id);
        } catch (err) {
          toast(errorText(err), { tone: "error" });
        }
      },
    },
  });
}

// ---------- add / edit ----------

function showForm(item: Item | null) {
  stopCode();
  const key = item?.id ?? NEW;
  // Reopening the same form isn't leaving it.
  if (openForm?.key === key) openForm = null;
  setView("items");
  const field = (label: string, input: HTMLElement, hint?: string) =>
    h("label", { class: "field" }, h("span", {}, label), input, hint ? h("small", { class: "hint" }, hint) : null);

  const saved: Draft = {
    title: item?.title ?? "",
    username: item?.username ?? "",
    password: item?.password ?? "",
    url: item?.url ?? "",
    totp: item?.totp ?? "",
    notes: item?.notes ?? "",
  };
  const draft = drafts.get(key);
  const start = draft ?? saved;
  // Back at the draft: the toast that pointed here has done its job.
  if (draft) dismissToast(key === NEW ? NEW_DRAFT_KEPT : EDIT_DRAFT_KEPT);

  const title = h("input", { value: start.title, required: true, autocomplete: "off" });
  const username = h("input", { value: start.username, autocomplete: "off", spellcheck: "false" });
  const password = h("input", { type: "password", id: "f-password", value: start.password, autocomplete: "off", class: "mono" });
  const reveal = button({ label: "Show password", icon: Eye, iconOnly: true });
  const setRevealed = (show: boolean) => {
    password.type = show ? "text" : "password";
    reveal.replaceChildren(icon(show ? EyeOff : Eye));
    reveal.setAttribute("aria-label", show ? "Hide password" : "Show password");
    reveal.title = show ? "Hide password" : "Show password";
  };
  reveal.addEventListener("click", () => setRevealed(password.type === "password"));

  // Generate: fills in a new random password and shows it, with length and symbols to
  // adjust (remembered for next time; they aren't secret).
  const prefs = generatorPrefs();
  const genLength = h("input", {
    type: "number", min: 8, max: 128, value: prefs.length, class: "gen-length", "aria-label": "Password length",
  });
  const genSymbols = h("input", { type: "checkbox", checked: prefs.symbols });
  const genOptions = h(
    "div",
    { class: "gen-options", hidden: true },
    h("label", { class: "gen-option" }, h("span", {}, "Length"), genLength),
    h("label", { class: "gen-option" }, genSymbols, h("span", {}, "Symbols")),
  );
  const generate = async () => {
    const length = Math.min(128, Math.max(8, Math.round(Number(genLength.value)) || 20));
    genLength.value = String(length);
    saveGeneratorPrefs({ length, symbols: genSymbols.checked });
    try {
      password.value = await api.generatePassword(length, genSymbols.checked);
    } catch (err) {
      return toast(errorText(err), { tone: "error" });
    }
    setRevealed(true);
    genOptions.hidden = false;
    // Same path as typing: agent detection and the unsaved-changes draft both follow.
    password.dispatchEvent(new Event("input", { bubbles: true }));
  };
  const genButton = button({ label: "Generate a password", icon: Dices, iconOnly: true, onClick: () => void generate() });
  genLength.addEventListener("change", () => void generate());
  genSymbols.addEventListener("change", () => void generate());
  const url = h("input", { value: start.url, autocomplete: "off", spellcheck: "false", placeholder: "github.com" });
  const totp = h("input", { value: start.totp, autocomplete: "off", spellcheck: "false", class: "mono" });
  const notes = h("textarea", { rows: 4 });
  notes.value = start.notes;

  const current = (): Draft => ({
    title: title.value,
    username: username.value,
    password: password.value,
    url: url.value,
    totp: totp.value,
    notes: notes.value,
  });
  const dirty = () => (Object.keys(saved) as (keyof Draft)[]).some((k) => current()[k] !== saved[k]);
  const discard = () => drafts.delete(key);

  // "Let agents use this": Keyhold works out the service from the key itself, so saving
  // a recognized API key is all it takes. Only a recognized service can be shared.
  const shareSwitch = h(
    "button",
    { type: "button", class: "switch", role: "switch", "aria-checked": "false", "aria-labelledby": "share-label" },
    h("span", { class: "switch-knob" }),
  );
  const shareText = h("p", { class: "muted share-text" });
  const shareLabel = h("span", { id: "share-label", class: "share-label" }, "Let agents use this key");
  const shareBox = h(
    "div",
    { class: "share-box", hidden: true },
    h("div", { class: "share-head" }, shareLabel, shareSwitch),
    shareText,
  );
  let detection: Detection = { kind: "empty" };
  let touched = false;
  const setShare = (on: boolean) => shareSwitch.setAttribute("aria-checked", String(on));
  const isShared = () => shareSwitch.getAttribute("aria-checked") === "true";
  shareSwitch.addEventListener("click", () => {
    if (shareSwitch.disabled) return;
    touched = true;
    setShare(!isShared());
    renderShare();
  });
  const renderShare = () => {
    shareBox.hidden = detection.kind === "empty";
    const shareable = detection.kind === "service" || (detection.kind === "websiteLogin" && !!detection.site);
    shareSwitch.disabled = !shareable;
    shareLabel.textContent = detection.kind === "websiteLogin" ? "Let agents log in with this" : "Let agents use this key";
    if (detection.kind === "websiteLogin") {
      if (!detection.site) {
        setShare(false);
        shareText.textContent = "Add the website above to let agents log in with this.";
      } else {
        shareText.textContent = isShared()
          ? `Agents can ask Keyhold to log in to ${detection.site}. You approve each login; Keyhold types the password itself, so it never appears in the agent's chat.`
          : `Switch on to let agents ask Keyhold to log in to ${detection.site}. You approve each login.`;
      }
    } else if (detection.kind === "service") {
      shareText.textContent = isShared()
        ? `${detection.label} key. Agents can use it as "${detection.name}", only with ${detection.host}. It never appears in their chat.`
        : detection.sensitive
          ? `${detection.label} key that can move money or manage other keys. Switch on only if your agent really needs it.`
          : `${detection.label} key. Switch on to let your agents use it.`;
    } else if (detection.kind === "unknownKey") {
      setShare(false);
      shareText.textContent = "Keyhold doesn't recognize this key's service. If an agent asks for it, you can approve it in one click.";
    }
  };
  let detectTimer: number | undefined;
  let detectSeq = 0;
  const detect = () => {
    window.clearTimeout(detectTimer);
    detectTimer = window.setTimeout(async () => {
      // Only the newest answer counts, even if replies arrive out of order.
      const seq = ++detectSeq;
      const result = await api.detectService(password.value, url.value).catch((): Detection => ({ kind: "empty" }));
      if (seq !== detectSeq) return;
      detection = result;
      // New everyday API keys are shared by default; live/admin keys and website logins
      // are opt-in. A choice the user made sticks.
      if (detection.kind === "service" && !detection.sensitive && !touched && !item) setShare(true);
      renderShare();
    }, 250);
  };
  password.addEventListener("input", detect);
  url.addEventListener("input", detect);
  if (item) {
    void api.itemSharing(item.id).then((s) => {
      // The switch reflects only access it made itself; approvals made by hand stay as they are.
      setShare(!!s?.auto);
      detect();
    }).catch(() => detect());
  } else {
    detect();
  }

  const error = h("p", { class: "form-error", role: "alert" });
  const save = button({ label: item ? "Save changes" : "Save login", variant: "primary", type: "submit" });

  const leave = () =>
    item ? select(item.id) : items.length ? select(items[0].id) : renderEmpty();
  // Cancel throws the changes away on purpose; every other way out keeps them as a draft.
  const cancel = () => {
    discard();
    openForm = null;
    void leave();
  };

  const restored = draft
    ? h(
        "div",
        { class: "draft-note", role: "status" },
        h("span", {}, "Restored your unsaved changes."),
        button({
          label: "Discard changes",
          onClick: () => {
            discard();
            openForm = null;
            showForm(item);
          },
        }),
      )
    : null;

  const form = h(
    "form",
    { class: "detail form", novalidate: true },
    h("h1", {}, item ? `Edit ${item.title}` : "New login"),
    restored,
    field("Name", title),
    field("Username or email", username),
    h(
      "div",
      { class: "field" },
      h("label", { for: "f-password" }, "Password"),
      h("div", { class: "input-with-action" }, password, reveal, genButton),
      genOptions,
    ),
    field("Website", url),
    shareBox,
    field("2FA setup key", totp, "Paste the key the site shows when you turn on 2FA, or its otpauth:// link."),
    field("Notes", notes),
    error,
    h("div", { class: "form-actions" }, save, button({ label: "Cancel", onClick: cancel })),
  );

  form.addEventListener("input", () => {
    if (dirty()) drafts.set(key, current());
    else discard();
  });
  form.addEventListener("keydown", (e) => {
    if (e.key === "Escape") void leave();
  });
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    error.textContent = "";
    if (!title.value.trim()) {
      error.textContent = "Give the login a name.";
      return title.focus();
    }
    try {
      const result = await busy(save, () =>
        api.saveItem({
          id: item?.id ?? null,
          title: title.value,
          username: username.value,
          password: password.value,
          url: url.value,
          totp: totp.value,
          notes: notes.value,
          // Only a recognized key has a switch; anything else keeps its agent access as is.
          // Only send a choice the user made (or a new login's default), so saving an edit never
          // quietly rewrites agent access.
          shareWithAgents:
            (touched || !item) && (detection.kind === "service" || (detection.kind === "websiteLogin" && detection.site))
              ? isShared()
              : null,
        }),
      );
      discard();
      openForm = null;
      await refreshList();
      await select(result.id);
      toast(
        result.agentAccessTurnedOn
          ? `Saved. Agent access is now on: connect your agent once under Agent access.`
          : result.sharedAs
            ? `Saved. Agents can use it as "${result.sharedAs}".`
            : item
              ? "Changes saved."
              : "Login saved.",
        { ms: result.agentAccessTurnedOn ? 7000 : 4000 },
      );
    } catch (err) {
      error.textContent = errorText(err);
    }
  });

  if (!item) {
    selectedId = null;
    renderList();
  }
  pane().replaceChildren(form);
  openForm = { key, dirty };
  title.focus();
}

interface GeneratorPrefs {
  length: number;
  symbols: boolean;
}
const GEN_KEY = "keyhold.generator";

function generatorPrefs(): GeneratorPrefs {
  try {
    const p = JSON.parse(localStorage.getItem(GEN_KEY) ?? "{}") as Partial<GeneratorPrefs>;
    return {
      length: typeof p.length === "number" ? p.length : 20,
      symbols: typeof p.symbols === "boolean" ? p.symbols : true,
    };
  } catch {
    return { length: 20, symbols: true };
  }
}

function saveGeneratorPrefs(p: GeneratorPrefs) {
  localStorage.setItem(GEN_KEY, JSON.stringify(p));
}

// ---------- keyboard, activity ----------

document.addEventListener("keydown", (e) => {
  if (!document.querySelector(".app")) return;
  const mod = e.ctrlKey || e.metaKey;
  const key = e.key.toLowerCase();
  if (mod && key === "l") {
    e.preventDefault();
    void api.lock();
  } else if (mod && key === "n") {
    e.preventDefault();
    showForm(null);
  } else if ((mod && key === "f") || (e.key === "/" && !isTyping(e))) {
    e.preventDefault();
    const s = document.getElementById("search") as HTMLInputElement | null;
    s?.focus();
    s?.select();
  }
});

function isTyping(e: Event) {
  const t = e.target as HTMLElement;
  return t.tagName === "INPUT" || t.tagName === "TEXTAREA";
}

/** Tells Rust the user is here, at most every 10 s, so auto-lock counts real idle time. */
function reportActivity() {
  let last = 0;
  const ping = () => {
    const now = Date.now();
    if (now - last < 10_000) return;
    last = now;
    void api.activity().catch(() => {});
  };
  for (const ev of ["keydown", "pointerdown", "pointermove", "wheel"]) {
    window.addEventListener(ev, ping, { passive: true });
  }
}

start().catch((err) => {
  root.replaceChildren(h("p", { class: "form-error", role: "alert" }, `Keyhold couldn't start: ${errorText(err)}`));
});
