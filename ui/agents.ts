import { Bot, Check, Circle, CircleCheck, Copy, Plus, RotateCcw, Trash2, X } from "lucide";
import { api, errorText, type AgentStatus, type Auth, type ItemSummary, type Preset } from "./api";
import { busy, button, h, icon, toast } from "./dom";

type AuthKind = Exclude<Auth["kind"], "website">;

const AUTH_LABEL: Record<AuthKind, string> = {
  bearer: "Bearer token",
  basic: "Username + password",
  header: "Custom header",
  query: "Query parameter",
};

export function authText(a: Auth): string {
  if (a.kind === "website") return "Website login";
  if (a.kind === "header") return `Header ${a.name}`;
  if (a.kind === "query") return `Query ?${a.name}=`;
  return AUTH_LABEL[a.kind];
}

interface Ctx {
  pane: HTMLElement;
  items: ItemSummary[];
  /** Re-renders this screen, e.g. after a change. */
  refresh: () => void;
}

let status: AgentStatus | null = null;

export async function loadStatus(): Promise<AgentStatus | null> {
  try {
    status = await api.agentStatus();
  } catch {
    status = null;
  }
  return status;
}

/** Things waiting for the user: agent requests and access paused after a leak. */
export function pendingCount(): number {
  return (status?.pending.length ?? 0) + (status?.grants.filter((g) => g.paused).length ?? 0);
}

function section(title: string, ...children: (Node | null)[]) {
  return h("section", { class: "agent-section" }, h("h2", {}, title), ...children);
}

/** The approval form: used for an agent's request and for adding access by hand. */
function hostOfUrl(url: string): string {
  try {
    return new URL(url.includes("://") ? url : `https://${url}`).hostname.toLowerCase();
  } catch {
    return "";
  }
}

/** True when `host` is the login's site or a subdomain of it (api.github.com for github.com). */
function hostMatchesLogin(host: string, loginUrl: string): boolean {
  const site = hostOfUrl(loginUrl).replace(/^www\./, "");
  const h = host.split(":")[0].toLowerCase();
  return !!site && (h === site || h.endsWith(`.${site}`));
}

const OTHER = "__other";
let presets: Preset[] = [];

function presetFor(host: string): Preset | undefined {
  return presets.find((p) => p.host === host.trim().toLowerCase());
}

function hint(text: string) {
  return h("small", { class: "hint" }, text);
}

/**
 * The approval form, for an agent's request and for adding access by hand. The user picks a
 * service and the login holding its key; host, name and how the key is sent are filled in
 * from the service and tucked under Details, open only when Keyhold can't fill them.
 */
function accessForm(ctx: Ctx, init: { requestId: string | null; host: string; name: string; auth: Auth }, onDone: () => void, onCancel?: () => void) {
  const service = h("select", { "aria-label": "Service" });
  if (!init.host) service.append(h("option", { value: "" }, "Choose a service…"));
  for (const p of presets) service.append(h("option", { value: p.host }, p.label));
  service.append(h("option", { value: OTHER }, "Other API…"));
  const known = presetFor(init.host);
  service.value = init.host ? (known ? known.host : OTHER) : "";
  const keyHint = hint("");

  // Never preselect: the user must consciously pick which secret leaves the vault.
  const login = h("select", { "aria-label": "Login that holds the key" });
  login.append(h("option", { value: "" }, ctx.items.length ? "Choose a login…" : "Save a login with the key first"));
  for (const i of ctx.items) login.append(h("option", { value: i.id }, i.username ? `${i.title} (${i.username})` : i.title));

  const host = h("input", { value: init.host, "aria-label": "API address", spellcheck: "false", placeholder: "api.example.com" });
  const name = h("input", { value: init.name, "aria-label": "Name agents use", spellcheck: "false", class: "mono" });
  const kind = h("select", { "aria-label": "How the key is sent" });
  for (const k of Object.keys(AUTH_LABEL) as AuthKind[]) kind.append(h("option", { value: k }, AUTH_LABEL[k]));
  kind.value = init.auth.kind === "website" ? "bearer" : init.auth.kind;
  const param = h("input", {
    value: init.auth.kind === "header" || init.auth.kind === "query" ? init.auth.name : "",
    "aria-label": "Header or parameter name",
    spellcheck: "false",
    class: "mono",
  });
  const paramField = h("label", { class: "field" }, h("span", {}, "Header or parameter name"), param, hint("Exactly as the API docs spell it."));
  const syncParam = () => {
    paramField.hidden = kind.value !== "header" && kind.value !== "query";
    param.placeholder = kind.value === "header" ? "x-api-key" : "api_key";
  };
  kind.addEventListener("change", syncParam);

  const setAuth = (a: Auth) => {
    kind.value = a.kind === "website" ? "bearer" : a.kind;
    param.value = a.kind === "header" || a.kind === "query" ? a.name : "";
    syncParam();
  };

  const details = h(
    "details",
    { class: "access-details" },
    h("summary", {}, "Details"),
    h(
      "div",
      { class: "form-grid" },
      h("label", { class: "field" }, h("span", {}, "API address"), host, hint("Keyhold sends the key to this address only. Find it in the service's API docs, e.g. api.github.com.")),
      h("label", { class: "field" }, h("span", {}, "Name agents use"), name, hint("The nickname your agent asks for. The key itself never appears in its chat.")),
      h("label", { class: "field" }, h("span", {}, "Sent as"), kind, hint("How the API expects the key. Its docs call it a bearer token, an API-key header or a query parameter.")),
      paramField,
    ),
  );

  let lastPresetName = "";
  const syncService = () => {
    const p = presets.find((x) => x.host === service.value);
    // A name filled in from the previous service is cleared; one the user typed is kept.
    if (name.value === lastPresetName) name.value = "";
    lastPresetName = p?.name ?? "";
    if (p) {
      host.value = p.host;
      name.value = p.name;
      setAuth(p.auth);
      keyHint.textContent = `Key to save in the login's password field: ${p.keyHint}`;
      details.open = false;
    } else if (service.value === OTHER) {
      if (presetFor(host.value)) host.value = "";
      keyHint.textContent = "Save the service's API key or token in a login's password field, then fill in the details from the service's API docs.";
      details.open = true;
    } else {
      keyHint.textContent = "Agent access works with API keys and tokens. Each service has a page where you create one.";
    }
    checkMatch();
  };

  // Typing a known host by hand fills in the usual name and auth style.
  host.addEventListener("change", async () => {
    try {
      const p = await api.agentPreset(host.value);
      host.value = p.host;
      if (!name.value || name.value === lastPresetName) name.value = p.name;
      lastPresetName = p.name;
      setAuth(p.auth);
      if (!init.requestId) {
        const known = presetFor(p.host);
        service.value = known ? known.host : OTHER;
        keyHint.textContent = known
          ? `Key to save in the login's password field: ${known.keyHint}`
          : "Save the service's API key or token in a login's password field, then fill in the details from the service's API docs.";
      }
      checkMatch();
    } catch {
      /* the approve call reports a bad host */
    }
  });

  // Warn when the chosen login is saved for a different site than the host it would go to:
  // that is exactly what a lookalike host (ithub.com for github.com) looks like.
  const mismatch = h("p", { class: "warning", role: "status" });
  const checkMatch = () => {
    const item = ctx.items.find((i) => i.id === login.value);
    const site = item ? hostOfUrl(item.url) : "";
    const h0 = host.value.trim().toLowerCase();
    if (!item || !h0) mismatch.textContent = "";
    else if (!site) mismatch.textContent = `"${item.title}" has no website saved, so Keyhold can't check it belongs to ${h0}. Make sure it does.`;
    else if (!hostMatchesLogin(h0, item.url)) mismatch.textContent = `"${item.title}" is saved for ${site}, not ${h0}. Only approve if you trust ${h0} with this key.`;
    else mismatch.textContent = "";
  };
  service.addEventListener("change", syncService);
  login.addEventListener("change", checkMatch);
  host.addEventListener("input", checkMatch);
  syncParam();
  // A request names its own host and style: keep those, just explain the service.
  if (init.requestId) {
    // One recognized key for exactly this service: pick it, so approving is one click.
    void api.agentMatchingLogins(init.host).then((ids) => {
      if (ids.length === 1 && !login.value) {
        login.value = ids[0];
        checkMatch();
      }
    }).catch(() => {
      // Nothing preselected; the user picks the login by hand.
    });
    // The agent asked for one service: approving must not quietly grant a different one.
    service.disabled = true;
    const p = presetFor(init.host);
    keyHint.textContent = p ? `Key in the login's password field: ${p.keyHint}` : "";
    details.open = !p || JSON.stringify(init.auth) !== JSON.stringify(p.auth);
  } else {
    syncService();
  }

  const error = h("p", { class: "form-error", role: "alert" });
  const approve = button({ label: init.requestId ? "Approve" : "Add access", icon: Check, variant: "primary", type: "submit" });
  const form = h(
    "form",
    { class: "access-form", novalidate: true },
    h(
      "div",
      { class: "form-grid" },
      h("label", { class: "field" }, h("span", {}, "Service"), service),
      h("label", { class: "field" }, h("span", {}, "Login that holds the key"), login),
    ),
    keyHint,
    details,
    mismatch,
    error,
    h(
      "div",
      { class: "form-actions" },
      approve,
      onCancel ? button({ label: init.requestId ? "Deny" : "Cancel", icon: X, onClick: onCancel }) : null,
    ),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    error.textContent = "";
    if (!service.value) return void (error.textContent = "Choose the service the agent should use.");
    if (!login.value) return void (error.textContent = "Choose the login that holds the key.");
    if (!host.value.trim()) {
      details.open = true;
      return void (error.textContent = "Fill in the API address under Details.");
    }
    const k = kind.value as AuthKind;
    const auth: Auth = k === "header" || k === "query" ? { kind: k, name: param.value.trim() } : { kind: k };
    try {
      await busy(approve, () =>
        api.agentApprove({ requestId: init.requestId, name: name.value, itemId: login.value, host: host.value, auth }),
      );
      toast(`Agents can now use "${name.value.trim() || "it"}" with ${host.value.trim()}.`);
      onDone();
    } catch (err) {
      details.open = true;
      error.textContent = errorText(err);
    }
  });
  return form;
}

/** What agent access can and can't do, said up front. */
function scopeNote() {
  return h(
    "p",
    { class: "scope-note" },
    "API keys: agents call the service through Keyhold. Website logins: you approve each one, then Keyhold types the password into its own browser. Either way the secret never appears in the agent's chat.",
  );
}

/** Three steps that tick themselves off; hidden once all are done. */
function gettingStarted(s: AgentStatus, onAdd: () => void) {
  const tried = s.activity.some((a) => a.status > 0 && a.status < 400);
  const added = s.grants.length > 0;
  let connected = false;
  const step = (done: boolean, title: string, body: Node | string, action?: Node) =>
    h(
      "li",
      { class: `gs-step${done ? " is-done" : ""}` },
      h("span", { class: "gs-icon" }, icon(done ? CircleCheck : Circle, 18)),
      h("div", { class: "gs-text" }, h("strong", {}, title), h("p", { class: "muted" }, body)),
      action ?? null,
    );
  const render = () => {
    list.replaceChildren(
      step(connected, "Connect your agent", "Click Connect next to it under Agents, then start a new session of that agent."),
      step(
        added,
        "Share a login",
        'Open a login and switch on "Let agents use this". Keyhold recognizes API keys and website logins by itself.',
        added ? undefined : button({ label: "Add access by hand", icon: Plus, onClick: onAdd }),
      ),
      step(tried, "Ask your agent to use it", 'For example: "Log in to Instagram with Keyhold" or "Use my GitHub key from Keyhold to list my repositories."'),
    );
    el.hidden = connected && added && tried;
  };
  const list = h("ol", { class: "gs-list" });
  const el = h("section", { class: "card card-pad getting-started" }, h("h2", {}, "Getting started"), scopeNote(), list);
  render();
  if (added && tried) {
    // Connection status arrives later; until then assume the user is set up.
    el.hidden = true;
  }
  return {
    el,
    setConnected(v: boolean) {
      connected = v;
      render();
    },
  };
}

/**
 * Website-login approvals, shown over whatever screen is open: the agent is waiting on them,
 * and the page address is the thing the user must check.
 */
export function renderFillPrompts(s: AgentStatus | null) {
  let host = document.getElementById("fill-prompts");
  if (!host) {
    host = h("div", { id: "fill-prompts", "aria-live": "assertive" });
    document.body.append(host);
  }
  const fills = s?.fills ?? [];
  const shown = new Set([...host.querySelectorAll<HTMLElement>("[data-fill]")].map((e) => e.dataset.fill));
  for (const el of host.querySelectorAll<HTMLElement>("[data-fill]")) {
    if (!fills.some((f) => f.id === el.dataset.fill)) el.remove();
  }
  for (const f of fills) {
    if (shown.has(f.id)) continue;
    const answer = (allow: boolean) => async () => {
      card.remove();
      await api.agentAnswerFill(f.id, allow).catch(() => {});
    };
    const card = h(
      "section",
      { class: "card card-pad fill-prompt", role: "alertdialog", "aria-label": `Allow login to ${f.site}?`, "data-fill": f.id },
      h("div", { class: "settings-title" }, icon(Bot, 18), h("h2", {}, `Log in to ${f.site}?`)),
      h(
        "p",
        {},
        f.agent ? `An agent calling itself ` : "An agent ",
        f.agent ? h("strong", {}, f.agent) : null,
        ` wants Keyhold to log in with "${f.login}" on this page:`,
      ),
      h("p", { class: "mono fill-url" }, f.url),
      h("p", { class: "muted fill-note" }, "Only allow it if this is the sign-in page you expect. Keyhold fills it and submits; the password never appears in the agent's chat."),
      h(
        "div",
        { class: "form-actions" },
        button({ label: "Allow", icon: Check, variant: "primary", onClick: answer(true) }),
        button({ label: "Decline", icon: X, onClick: answer(false) }),
      ),
    );
    host.append(card);
    // Focus the card, not Allow: a prompt that pops up while you type must not be approved
    // by a stray Enter or Space.
    card.tabIndex = -1;
    card.focus();
  }
}

export async function renderAgentScreen(ctx: Ctx) {
  const s = await loadStatus();
  if (!s) return;
  if (!presets.length) presets = await api.agentPresets().catch(() => []);
  const { pane } = ctx;

  const toggle = h(
    "button",
    { type: "button", class: "switch", role: "switch", "aria-checked": String(s.enabled), "aria-label": "Agent access" },
    h("span", { class: "switch-knob" }),
  );
  toggle.addEventListener("click", async () => {
    toggle.disabled = true;
    try {
      await api.agentSetEnabled(!s.enabled);
      ctx.refresh();
    } catch (err) {
      toast(errorText(err), { tone: "error", ms: 8000 });
      toggle.disabled = false;
    }
  });

  const head = h(
    "header",
    { class: "agent-head" },
    h("div", { class: "lock-mark" }, icon(Bot, 22)),
    h(
      "div",
      { class: "detail-title" },
      h("h1", {}, "Agent access"),
      h("p", { class: "muted" }, "Let AI agents use your API keys without ever seeing them."),
    ),
    toggle,
  );

  if (!s.enabled) {
    pane.replaceChildren(
      h(
        "article",
        { class: "detail" },
        head,
        h(
          "section",
          { class: "card card-pad" },
          h("p", {}, "Turn this on to let agents like Claude Code, Codex and Cursor call services such as GitHub or OpenAI with keys saved in Keyhold."),
          h(
            "ol",
            { class: "steps muted" },
            h("li", {}, "Connect your agent with one click."),
            h("li", {}, "Choose which key it may use, and with which service."),
            h("li", {}, "Keyhold adds the key to the agent's requests, so it never appears in the agent's chat."),
          ),
          scopeNote(),
        ),
      ),
    );
    return;
  }

  const article = h("article", { class: "detail" }, head);
  const checklist = gettingStarted(s, () => openAdd());
  if (checklist) article.append(checklist.el);

  // Requests waiting for the user come first: they're why the user is here.
  for (const r of s.pending) {
    const card = h(
      "section",
      { class: "card card-pad request" },
      // The agent names itself and writes the reason, so both are shown as its claims.
      r.agent
        ? h("p", { class: "request-title" }, "An agent calling itself ", h("strong", {}, r.agent), " asks to use a login with ", h("strong", {}, r.host))
        : h("p", { class: "request-title" }, "An unnamed agent asks to use a login with ", h("strong", {}, r.host)),
      r.reason ? h("p", { class: "muted request-reason" }, `Its reason: "${r.reason}"`) : null,
      !r.knownService
        ? h("p", { class: "warning" }, `Keyhold doesn't know ${r.host}. Check it's the real address of the service, and how it expects the key, before approving.`)
        : r.authDiffers
          ? h("p", { class: "warning" }, `The agent asked to send it as "${authText(r.auth)}", which isn't how ${r.host} normally takes it. Use the usual way unless you know better.`)
          : null,
    );
    card.append(
      accessForm(ctx, { requestId: r.id, host: r.host, name: r.name, auth: r.auth }, ctx.refresh, async () => {
        await api.agentDeny(r.id);
        ctx.refresh();
      }),
    );
    article.append(card);
  }

  // Agents
  const agentRows = h("div", { class: "card" }, h("div", { class: "row muted" }, h("span", {}, "Looking for agents…")));
  article.append(section("Agents", agentRows));
  void api.agentListAgents().then((agents) => {
    checklist?.setConnected(agents.some((a) => a.connected));
    agentRows.replaceChildren(
      ...agents.map((a) => {
        const state = a.connected ? "Connected" : a.installed ? "Not connected" : "Not installed";
        const btn = button({
          label: a.connected ? "Disconnect" : "Connect",
          variant: a.connected ? "ghost" : "primary",
        });
        btn.hidden = !a.installed && !a.connected;
        btn.addEventListener("click", () =>
          busy(btn, async () => {
            try {
              await (a.connected ? api.agentDisconnect(a.id) : api.agentConnect(a.id));
              toast(a.connected ? `${a.name} disconnected.` : `${a.name} connected. Start a new ${a.name} session to use it.`);
              ctx.refresh();
            } catch (err) {
              toast(errorText(err), { tone: "error", ms: 8000 });
            }
          }),
        );
        return h(
          "div",
          { class: "row" },
          h("span", { class: "row-label agent-name" }, a.name),
          h("span", { class: `status-dot ${a.connected ? "is-on" : ""}` }, state),
          h("div", { class: "row-actions" }, btn),
        );
      }),
      h(
        "div",
        { class: "row" },
        h("span", { class: "row-label agent-name" }, "Other agent"),
        h("span", { class: "muted" }, "Paste the setup into its MCP settings"),
        h(
          "div",
          { class: "row-actions" },
          button({
            label: "Copy setup",
            icon: Copy,
            onClick: async () => {
              try {
                await api.agentCopySnippet();
                toast("Setup copied.");
              } catch (err) {
                toast(errorText(err), { tone: "error" });
              }
            },
          }),
        ),
      ),
    );
  }).catch((err) => {
    agentRows.replaceChildren(h("div", { class: "row form-error", role: "alert" }, `Couldn't look for agents: ${errorText(err)}`));
  });

  // What agents can use
  const grants = h("div", { class: "card" });
  if (!s.grants.length) {
    grants.append(
      h("p", { class: "card-pad muted" }, "Nothing yet. Add a key below, or ask your agent to use one: its request shows up at the top of this page for you to approve."),
    );
  }
  for (const g of s.grants) {
    grants.append(
      h(
        "div",
        { class: "row grant" },
        h("span", { class: "mono grant-name" }, g.name),
        h(
          "div",
          { class: "row-value" },
          h("span", {}, g.login || "Deleted login"),
          h("span", { class: "muted grant-meta" }, ` → ${g.host} · ${authText(g.auth)}`),
          g.paused
            ? h(
                "p",
                { class: "warning grant-paused" },
                `Paused: a response from ${g.host} contained part of this key. An agent may have been trying to read it. Check Recent activity, and consider replacing the key, before you resume.`,
              )
            : null,
        ),
        h(
          "div",
          { class: "row-actions" },
          g.paused
            ? button({
                label: "Resume",
                onClick: async () => {
                  try {
                    await api.agentResumeGrant(g.id);
                    ctx.refresh();
                  } catch (err) {
                    toast(errorText(err), { tone: "error" });
                  }
                },
              })
            : null,
          button({
            label: `Remove access ${g.name}`,
            icon: Trash2,
            iconOnly: true,
            variant: "danger",
            onClick: async () => {
              try {
                await api.agentRemoveGrant(g.id);
              } catch (err) {
                return toast(errorText(err), { tone: "error" });
              }
              ctx.refresh();
              toast(`Removed "${g.name}".`, {
                ms: 8000,
                action: {
                  label: "Undo",
                  run: async () => {
                    try {
                      await api.agentApprove({ requestId: null, name: g.name, itemId: g.itemId, host: g.host, auth: g.auth });
                      ctx.refresh();
                    } catch (err) {
                      toast(errorText(err), { tone: "error" });
                    }
                  },
                },
              });
            },
          }),
        ),
      ),
    );
  }
  const addSlot = h("div", {});
  const openAdd = () => {
    addBtn.hidden = true;
    addSlot.replaceChildren(
      h(
        "div",
        { class: "card card-pad" },
        accessForm(ctx, { requestId: null, host: "", name: "", auth: { kind: "bearer" } }, ctx.refresh, () => {
          addSlot.replaceChildren();
          addBtn.hidden = false;
        }),
      ),
    );
    addSlot.scrollIntoView({ behavior: "smooth", block: "nearest" });
    addSlot.querySelector("select")?.focus();
  };
  const addBtn = button({ label: "Add access", icon: Plus, onClick: openAdd });
  article.append(
    section(
      "What agents can use",
      h("p", { class: "muted section-intro" }, "Each line lets agents use one saved key with one service. They never see the key."),
      grants,
      addSlot,
      h("div", {}, addBtn),
    ),
  );

  // Activity
  const log = h("div", { class: "card" });
  if (!s.activity.length) log.append(h("p", { class: "card-pad muted" }, "Requests agents make with your logins will show up here."));
  for (const a of s.activity.slice(0, 20)) {
    const ok = a.status > 0 && a.status < 400;
    log.append(
      h(
        "div",
        { class: "row activity" },
        h("span", { class: "muted activity-time" }, new Date(a.at * 1000).toLocaleTimeString()),
        h(
          "div",
          { class: "row-value" },
          h("span", { class: "mono" }, `${a.method} ${a.host}${a.path}`),
          a.note ? h("span", { class: "muted activity-note" }, a.note) : null,
        ),
        h("span", { class: `badge ${ok ? "badge-ok" : "badge-bad"}` }, a.status ? String(a.status) : "Refused"),
      ),
    );
  }
  article.append(section("Recent activity", log));

  article.append(
    h(
      "div",
      { class: "agent-foot" },
      button({
        label: "Reset agent token",
        icon: RotateCcw,
        onClick: async (e) => {
          const btn = e.currentTarget as HTMLButtonElement;
          await busy(btn, async () => {
            try {
              await api.agentResetToken();
              toast("Token reset. Agents Keyhold connected were updated.");
            } catch (err) {
              toast(errorText(err), { tone: "error", ms: 8000 });
            }
          });
        },
      }),
      h("small", { class: "muted" }, "Cuts off every agent at once. Keyhold reconnects the ones it set up. Running sessions need a restart."),
    ),
  );

  pane.replaceChildren(article);
}
