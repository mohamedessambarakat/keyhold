import { Download, FileWarning, KeyRound, RefreshCw, Settings } from "lucide";
import { api, errorText } from "./api";
import { busy, button, h, icon, toast } from "./dom";

function passwordField(label: string, autocomplete: string, hintText?: string) {
  const input = h("input", { type: "password", autocomplete, required: true });
  const field = h("label", { class: "field" }, h("span", {}, label), input, hintText ? h("small", { class: "hint" }, hintText) : null);
  return { input, field };
}

function changePasswordCard() {
  const current = passwordField("Current master password", "current-password");
  const next = passwordField("New master password", "new-password", "At least 10 characters. It can't be recovered, so write it down somewhere safe.");
  const again = passwordField("Type the new one again", "new-password");
  const error = h("p", { class: "form-error", role: "alert" });
  const save = button({ label: "Change master password", variant: "primary", type: "submit" });
  const form = h(
    "form",
    { class: "card card-pad settings-card", novalidate: true },
    h("div", { class: "settings-title" }, icon(KeyRound, 18), h("h2", {}, "Master password")),
    current.field,
    next.field,
    again.field,
    h(
      "p",
      { class: "muted settings-note" },
      "Backups you saved before keep opening with the old password.",
    ),
    error,
    h("div", { class: "form-actions" }, save),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    error.textContent = "";
    if (!current.input.value) return void (error.textContent = "Enter your current master password.");
    // Count characters the way the vault does, not UTF-16 code units.
    if ([...next.input.value].length < 10) return void (error.textContent = "Use at least 10 characters for the new password.");
    if (next.input.value !== again.input.value) return void (error.textContent = "The two new passwords don't match.");
    if (next.input.value === current.input.value) return void (error.textContent = "The new password is the same as the current one.");
    try {
      await busy(save, () => api.changeMasterPassword(current.input.value, next.input.value));
      for (const f of [current, next, again]) f.input.value = "";
      toast("Master password changed. Use the new one next time you unlock.");
    } catch (err) {
      error.textContent = errorText(err);
    }
  });
  return form;
}

function exportCard() {
  const backup = button({ label: "Save encrypted backup", icon: Download });
  backup.addEventListener("click", () =>
    busy(backup, async () => {
      try {
        const path = await api.exportBackup();
        if (path) toast(`Backup saved to ${path}`, { ms: 6000 });
      } catch (err) {
        toast(errorText(err), { tone: "error", ms: 8000 });
      }
    }),
  );

  // The plain-text export sits behind a second step and the master password.
  const csvSlot = h("div", {});
  const csvOpen = button({ label: "Export as CSV (unencrypted)", icon: FileWarning });
  csvOpen.addEventListener("click", () => {
    csvOpen.hidden = true;
    const pw = passwordField("Master password", "current-password");
    const error = h("p", { class: "form-error", role: "alert" });
    const go = button({ label: "Export unencrypted CSV", variant: "primary", type: "submit" });
    const cancel = button({
      label: "Cancel",
      onClick: () => {
        csvSlot.replaceChildren();
        csvOpen.hidden = false;
      },
    });
    const form = h(
      "form",
      { class: "csv-confirm", novalidate: true },
      h(
        "p",
        { class: "warning" },
        "This file holds every password and 2FA key in plain text. Anyone who opens it can read them. Import it where you need it, then delete it.",
      ),
      pw.field,
      error,
      h("div", { class: "form-actions" }, go, cancel),
    );
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      error.textContent = "";
      if (!pw.input.value) return void (error.textContent = "Enter your master password.");
      try {
        const path = await busy(go, () => api.exportCsv(pw.input.value));
        pw.input.value = "";
        if (path) {
          toast(`Exported to ${path}. Delete it once you've imported it.`, { ms: 8000 });
          csvSlot.replaceChildren();
          csvOpen.hidden = false;
        }
      } catch (err) {
        error.textContent = errorText(err);
      }
    });
    csvSlot.replaceChildren(form);
    pw.input.focus();
  });

  return h(
    "section",
    { class: "card card-pad settings-card" },
    h("div", { class: "settings-title" }, icon(Download, 18), h("h2", {}, "Export")),
    h(
      "div",
      { class: "export-option" },
      h("div", {}, h("strong", {}, "Encrypted backup"), h("p", { class: "muted" }, "A copy of your vault. Safe to keep anywhere: it opens with your master password.")),
      backup,
    ),
    h(
      "div",
      { class: "export-option" },
      h(
        "div",
        {},
        h("strong", {}, "CSV for another password manager"),
        h("p", { class: "muted" }, "Bitwarden's format, which most password managers can import. Not encrypted."),
      ),
      csvOpen,
    ),
    csvSlot,
  );
}

/** Shows the version, checks GitHub for a newer signed release, installs it in place. */
export function updatesCard(autoCheck = false) {
  const status = h("p", { class: "muted settings-note" }, "");
  const check = button({ label: "Check for updates", icon: RefreshCw });
  const install = button({ label: "Install and restart", variant: "primary" });
  install.hidden = true;
  const run = async () => {
    status.textContent = "Checking…";
    try {
      const u = await api.checkUpdate();
      if (u.available) {
        status.textContent = `Keyhold ${u.available} is available (you have ${u.current}).`;
        install.hidden = false;
      } else {
        status.textContent = `You have the latest version (${u.current}).`;
      }
    } catch (err) {
      status.textContent = errorText(err);
    }
  };
  check.addEventListener("click", () => busy(check, run));
  install.addEventListener("click", () =>
    busy(install, async () => {
      try {
        status.textContent = "Downloading the update. Keyhold restarts when it's done; unlock it again after.";
        await api.installUpdate();
      } catch (err) {
        status.textContent = errorText(err);
      }
    }),
  );
  if (autoCheck) void run();
  return h(
    "section",
    { class: "card card-pad settings-card" },
    h("div", { class: "settings-title" }, icon(RefreshCw, 18), h("h2", {}, "Updates")),
    status,
    h("div", { class: "form-actions" }, check, install),
  );
}

export function renderSettings(pane: HTMLElement) {
  pane.replaceChildren(
    h(
      "article",
      { class: "detail" },
      h(
        "header",
        { class: "agent-head" },
        h("div", { class: "lock-mark" }, icon(Settings, 22)),
        h("div", { class: "detail-title" }, h("h1", {}, "Settings")),
      ),
      updatesCard(true),
      changePasswordCard(),
      exportCard(),
    ),
  );
}
