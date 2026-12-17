import { Bot, Check, Copy, Plus, RotateCcw, Trash2, X } from "lucide";
import { api, errorText, type AgentStatus, type Auth, type ItemSummary } from "./api";
import { busy, button, h, icon, toast } from "./dom";

type AuthKind = Auth["kind"];

const AUTH_LABEL: Record<AuthKind, string> = {
  bearer: "Bearer token",
  basic: "Username + password",
  header: "Custom header",
  query: "Query parameter",
};

export function authText(a: Auth): string {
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

function accessForm(ctx: Ctx, init: { requestId: string | null; host: string; name: string; auth: Auth }, onDone: () => void, onCancel?: () => void) {
  // Never preselect: the user must consciously pick which secret leaves the vault.
  const login = h("select", { "aria-label": "Login to use" });
  login.append(h("option", { value: "" }, ctx.items.length ? "Choose a login…" : "Save a login first"));
  for (const i of ctx.items) login.append(h("option", { value: i.id }, i.username ? `${i.title} (${i.username})` : i.title));

  const host = h("input", { value: init.host, "aria-label": "Host", spellcheck: "false", placeholder: "api.github.com" });
  const name = h("input", { value: init.name, "aria-label": "Name agents use", spellcheck: "false", class: "mono" });
  const kind = h("select", { "aria-label": "How the service expects it" });
  for (const k of Object.keys(AUTH_LABEL) as AuthKind[]) kind.append(h("option", { value: k }, AUTH_LABEL[k]));
  kind.value = init.auth.kind;
  const param = h("input", {
    value: init.auth.kind === "header" || init.auth.kind === "query" ? init.auth.name : "",
    "aria-label": "Header or parameter name",
    spellcheck: "false",
    class: "mono",
  });
  const paramField = h("label", { class: "field" }, h("span", {}, "Name of the header or parameter"), param);
  const syncParam = () => {
    paramField.hidden = kind.value !== "header" && kind.value !== "query";
    param.placeholder = kind.value === "header" ? "x-api-key" : "key";
  };
  kind.addEventListener("change", syncParam);
  syncParam();

  // Typing a known host fills in the usual name and auth style.
  host.addEventListener("change", async () => {
    try {
      const p = await api.agentPreset(host.value);
      host.value = p.host;
      if (!name.value) name.value = p.name;
      kind.value = p.auth.kind;
      param.value = p.auth.kind === "header" || p.auth.kind === "query" ? p.auth.name : "";
      syncParam();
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
    else if (!hostMatchesLogin(h0, item.url)) mismatch.textContent = `"${item.title}" is saved for ${site}, not ${h0}. Only approve if you trust ${h0} with this password.`;
    else mismatch.textContent = "";
  };
  login.addEventListener("change", checkMatch);
  host.addEventListener("input", checkMatch);

  const error = h("p", { class: "form-error", role: "alert" });
  const approve = button({ label: init.requestId ? "Approve" : "Add access", icon: Check, variant: "primary", type: "submit" });
  const form = h(
    "form",
    { class: "access-form", novalidate: true },
    h(
      "div",
      { class: "form-grid" },
      h("label", { class: "field" }, h("span", {}, "Login"), login),
      h("label", { class: "field" }, h("span", {}, "Only for host"), host),
      h("label", { class: "field" }, h("span", {}, "Name agents use"), name),
      h("label", { class: "field" }, h("span", {}, "Sent as"), kind),
      paramField,
    ),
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
    if (!login.value) return void (error.textContent = "Choose which login the agent may use.");
    const k = kind.value as AuthKind;
    const auth: Auth = k === "header" || k === "query" ? { kind: k, name: param.value.trim() } : { kind: k };
    try {
      await busy(approve, () =>
        api.agentApprove({ requestId: init.requestId, name: name.value, itemId: login.value, host: host.value, auth }),
      );
      toast(`Agents can now use "${name.value.trim() || "it"}" with ${host.value.trim()}.`);
      onDone();
    } catch (err) {
      error.textContent = errorText(err);
    }
  });
  return form;
}

export async function renderAgentScreen(ctx: Ctx) {
  const s = await loadStatus();
  if (!s) return;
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
      h("p", { class: "muted" }, "AI agents can use the logins you approve here, but never see the passwords."),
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
          h("p", {}, "Turn this on to let agents like Claude Code, Codex and Cursor call APIs with your saved logins."),
          h(
            "ol",
            { class: "steps muted" },
            h("li", {}, "Connect your agent below with one click."),
            h("li", {}, "The agent asks for what it needs, and you approve each one here."),
            h("li", {}, "Keyhold adds the password to the agent's requests and hides it from the agent."),
          ),
        ),
      ),
    );
    return;
  }

  const article = h("article", { class: "detail" }, head);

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
  });

  // Approved access
  const grants = h("div", { class: "card" });
  if (!s.grants.length) {
    grants.append(h("p", { class: "card-pad muted" }, "Nothing approved yet. When an agent asks for access, it shows up at the top of this page."));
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
                `Paused: a response from ${g.host} contained part of this password. An agent may have been trying to read it. Check Recent activity, and consider changing the password, before you resume.`,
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
  const addBtn = button({
    label: "Add access",
    icon: Plus,
    onClick: () => {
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
      addSlot.querySelector("select")?.focus();
    },
  });
  article.append(section("Approved access", grants, addSlot, h("div", {}, addBtn)));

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
