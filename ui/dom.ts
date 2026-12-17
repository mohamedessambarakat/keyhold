import { createElement, type IconNode } from "lucide";

type Child = Node | string | null | undefined | false;
type Attrs = Record<string, string | number | boolean | EventListener | undefined>;

/** Builds an element. Text always goes in as text nodes, never as HTML. */
export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Attrs = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === false) continue;
    if (key.startsWith("on") && typeof value === "function") {
      el.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === "value" && "value" in el) {
      (el as HTMLInputElement).value = String(value);
    } else {
      el.setAttribute(key, value === true ? "" : String(value));
    }
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child);
  }
  return el;
}

export function icon(node: IconNode, size = 16): SVGElement {
  return createElement(node, { width: size, height: size, "stroke-width": 1.75, "aria-hidden": "true" });
}

interface ButtonOpts {
  label: string;
  icon?: IconNode;
  variant?: "primary" | "ghost" | "danger";
  /** Icon-only buttons still get an accessible name and a tooltip. */
  iconOnly?: boolean;
  type?: "button" | "submit";
  onClick?: (e: MouseEvent) => void;
}

export function button(o: ButtonOpts): HTMLButtonElement {
  return h(
    "button",
    {
      type: o.type ?? "button",
      class: `btn btn-${o.variant ?? "ghost"}${o.iconOnly ? " btn-icon" : ""}`,
      "aria-label": o.iconOnly ? o.label : undefined,
      title: o.iconOnly ? o.label : undefined,
      onclick: o.onClick as EventListener | undefined,
    },
    o.icon ? icon(o.icon) : null,
    o.iconOnly ? null : h("span", {}, o.label),
  );
}

/** Marks a button busy until `work` settles, so every click answers at once. */
export async function busy<T>(btn: HTMLButtonElement, work: () => Promise<T>): Promise<T> {
  btn.disabled = true;
  btn.classList.add("is-busy");
  try {
    return await work();
  } finally {
    btn.disabled = false;
    btn.classList.remove("is-busy");
  }
}

interface ToastOpts {
  action?: { label: string; run: () => void };
  tone?: "info" | "error";
  ms?: number;
}

export function toast(message: string, o: ToastOpts = {}): void {
  const host = document.getElementById("toasts")!;
  const el = h(
    "div",
    { class: `toast toast-${o.tone ?? "info"}`, role: o.tone === "error" ? "alert" : "status" },
    h("span", {}, message),
  );
  const close = () => {
    el.classList.add("is-leaving");
    el.addEventListener("animationend", () => el.remove(), { once: true });
    // Reduced motion has no animation, so make sure it still goes.
    setTimeout(() => el.remove(), 400);
  };
  if (o.action) {
    const { label, run } = o.action;
    el.append(
      h("button", { type: "button", class: "toast-action", onclick: () => { run(); close(); } }, label),
    );
  }
  // The same message again replaces the old toast rather than stacking a copy.
  for (const t of host.querySelectorAll(".toast:not(.is-leaving)")) {
    if (t.firstElementChild?.textContent === message) t.remove();
  }
  // Newest wins: keep at most two on screen so they never bury the content.
  const live = [...host.querySelectorAll(".toast:not(.is-leaving)")];
  live.slice(0, Math.max(0, live.length - 1)).forEach((t) => t.remove());
  host.append(el);
  setTimeout(close, o.ms ?? 4000);
}

/** Takes away a toast showing this message, if one is up. */
export function dismissToast(message: string): void {
  for (const t of document.querySelectorAll("#toasts .toast")) {
    if (t.firstElementChild?.textContent === message) t.remove();
  }
}

export function clearToasts(): void {
  document.getElementById("toasts")?.replaceChildren();
}
