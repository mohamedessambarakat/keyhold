//! Settings screen: change the master password, import, and export the vault.

use std::path::PathBuf;

use tauri::{AppHandle, Manager};
use serde::Serialize;
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_updater::UpdaterExt;
use zeroize::Zeroizing;

use crate::{AppState, CmdResult};

/// Asks where to save, with a native dialog. `None` means the user cancelled.
fn ask_save_path(app: &AppHandle, title: &str, file_name: &str, filter: (&str, &[&str])) -> Option<PathBuf> {
    let mut dialog = app.dialog().file();
    // Attach it to Keyhold's window so it's modal there instead of floating on its own.
    if let Some(w) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&w);
    }
    dialog
        .set_title(title)
        .set_file_name(file_name)
        .add_filter(filter.0, filter.1)
        .blocking_save_file()
        .and_then(|p| p.as_path().map(|p| p.to_path_buf()))
}

fn today() -> String {
    civil_date((crate::now_secs() / 86_400) as i64)
}

/// Days since 1970-01-01 to a YYYY-MM-DD date (Howard Hinnant's algorithm), so naming a
/// file doesn't need a date library.
fn civil_date(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[tauri::command]
pub async fn change_master_password(current: String, new: String, app: AppHandle) -> CmdResult<()> {
    let (current, new) = (Zeroizing::new(current), Zeroizing::new(new));
    // Two Argon2id runs: off the UI thread, and without holding the vault lock so the rest
    // of the app stays responsive meanwhile.
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let check = state.with_vault(|v| Ok(v.key_check()))?;
        let rekey = check.rekey(&current, &new).map_err(|e| e.to_string())?;
        state.with_vault(|v| v.apply_rekey(rekey).map_err(|e| e.to_string()))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn export_backup(app: AppHandle) -> CmdResult<Option<String>> {
    tauri::async_runtime::spawn_blocking(move || {
        let name = format!("keyhold-backup-{}.keyhold", today());
        let Some(dest) = ask_save_path(&app, "Save encrypted backup", &name, ("Keyhold vault", &["keyhold"])) else {
            return Ok(None);
        };
        app.state::<AppState>().with_vault(|v| v.export_backup(&dest).map_err(|e| e.to_string()))?;
        Ok(Some(dest.display().to_string()))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Plain-text export, so it asks for the master password first: someone who walks up to an
/// unlocked Keyhold shouldn't be able to dump every password in two clicks.
#[tauri::command]
pub async fn export_csv(password: String, app: AppHandle) -> CmdResult<Option<String>> {
    let password = Zeroizing::new(password);
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let check = state.with_vault(|v| Ok(v.key_check()))?;
        if !check.verify(&password) {
            return Err("That master password isn't right.".to_string());
        }
        let name = format!("keyhold-export-{}.csv", today());
        let Some(dest) = ask_save_path(&app, "Save unencrypted export", &name, ("CSV", &["csv"])) else {
            return Ok(None);
        };
        let csv = state.with_vault(|v| Ok(v.export_csv()))?;
        crate::connect::write_private(&dest, csv.as_bytes())?;
        Ok(Some(dest.display().to_string()))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    /// Ids of the new logins, so the import can be undone.
    ids: Vec<String>,
    /// Already in Keyhold (same site, username and password).
    existing: usize,
    /// The same login more than once in the file; imported once.
    repeated: usize,
    /// When the import was saved, so Undo can leave logins edited since then alone.
    at: u64,
    /// Rows that aren't logins or have nothing to save.
    skipped: usize,
    file: String,
}

/// Imports logins from another password manager's CSV export. `None` means the user
/// cancelled the file picker. Imported logins are never shared with agents.
#[tauri::command]
pub async fn import_csv(app: AppHandle) -> CmdResult<Option<ImportResult>> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut dialog = app.dialog().file();
        if let Some(w) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&w);
        }
        let Some(path) = dialog
            .set_title("Import logins from a CSV export")
            .add_filter("CSV", &["csv"])
            .blocking_pick_file()
            .and_then(|p| p.as_path().map(|p| p.to_path_buf()))
        else {
            return Ok(None);
        };
        let bytes = Zeroizing::new(std::fs::read(&path).map_err(|e| format!("Couldn't read {}: {e}", path.display()))?);
        let text = std::str::from_utf8(&bytes).map_err(|_| "That file isn't a text CSV export. Export a CSV from your password manager and pick that.".to_string())?;
        let parsed = crate::import::logins_from_csv(text)?;
        let state = app.state::<AppState>();
        let mut skipped = parsed.skipped;
        let (mut existing, mut repeated) = (0, 0);
        let at = crate::now_secs();
        let ids = state.with_vault(|v| {
            let mut fresh: Vec<crate::vault::Item> = Vec::new();
            for item in parsed.items {
                let Ok(mut item) = crate::validated(item) else {
                    skipped += 1;
                    continue;
                };
                if v.items().iter().any(|i| crate::import::same_login(i, &item)) {
                    existing += 1;
                } else if fresh.iter().any(|i| crate::import::same_login(i, &item)) {
                    repeated += 1;
                } else {
                    item.updated_at = at;
                    fresh.push(item);
                }
            }
            let ids = fresh.iter().map(|i| i.id.clone()).collect();
            v.add_many(fresh).map_err(|e| e.to_string())?;
            Ok(ids)
        })?;
        Ok(Some(ImportResult { ids, existing, repeated, at, skipped, file: path.display().to_string() }))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Undoes an import: removes the logins it added, except any edited since.
#[tauri::command]
pub async fn undo_import(ids: Vec<String>, at: u64, app: AppHandle) -> CmdResult<usize> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<AppState>().with_vault(|v| {
            let untouched: Vec<String> =
                ids.into_iter().filter(|id| v.item(id).is_some_and(|i| i.updated_at <= at)).collect();
            v.remove_many(&untouched).map_err(|e| e.to_string())
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// What went wrong with an update, in words that say what to do next.
fn update_error(e: &tauri_plugin_updater::Error, doing: &str) -> String {
    use tauri_plugin_updater::Error as E;
    match e {
        E::ReleaseNotFound | E::Reqwest(_) | E::Network(_) => {
            format!("Couldn't reach the update server to {doing}. Check your internet connection, then try again.")
        }
        E::Minisign(_) | E::SignatureUtf8(_) => {
            "The update's signature didn't match Keyhold's, so it wasn't installed. Your current version is unchanged.".into()
        }
        other => format!("Couldn't {doing} ({other})."),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    current: String,
    /// The newer version on offer, if any.
    available: Option<String>,
    notes: Option<String>,
}

/// Asks GitHub whether a newer signed release exists.
#[tauri::command]
pub async fn check_update(app: AppHandle) -> CmdResult<UpdateInfo> {
    let current = app.package_info().version.to_string();
    let update = app
        .updater()
        .map_err(|e| e.to_string())?
        .check()
        .await
        .map_err(|e| update_error(&e, "check for updates"))?;
    Ok(UpdateInfo {
        current,
        available: update.as_ref().map(|u| u.version.clone()),
        notes: update.and_then(|u| u.body),
    })
}

/// Downloads the update, checks its signature, installs it and restarts Keyhold.
#[tauri::command]
pub async fn install_update(app: AppHandle) -> CmdResult<()> {
    if cfg!(debug_assertions) {
        return Err("Dev builds don't install updates.".into());
    }
    // On Windows the installer exits Keyhold without returning here, so lock right before
    // that happens (vault, browser and clipboard).
    let handle = app.clone();
    let update = app
        .updater_builder()
        .on_before_exit(move || crate::lock_now(&handle, &handle.state::<AppState>()))
        .build()
        .map_err(|e| e.to_string())?
        .check()
        .await
        .map_err(|e| update_error(&e, "check for updates"))?
        .ok_or("Keyhold is already up to date.")?;
    // The plugin verifies the download against the public key in tauri.conf.json before
    // installing, so a tampered file is refused.
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|e| update_error(&e, "install the update"))?;
    // macOS returns here: lock first so nothing decrypted outlives the restart.
    crate::lock_now(&app, &app.state::<AppState>());
    app.restart();
}

#[cfg(test)]
mod tests {
    #[test]
    fn update_errors_say_what_to_do() {
        use tauri_plugin_updater::Error as E;
        let offline = super::update_error(&E::ReleaseNotFound, "check for updates");
        assert!(offline.starts_with("Couldn't reach the update server to check for updates."), "{offline}");
        assert!(!offline.contains("JSON"));
        let sig = super::update_error(&E::SignatureUtf8("x".into()), "install the update");
        assert!(sig.contains("signature didn't match"), "{sig}");
    }

    #[test]
    fn civil_date_matches_known_dates() {
        assert_eq!(super::civil_date(0), "1970-01-01");
        assert_eq!(super::civil_date(11_016), "2000-02-29");
        assert_eq!(super::civil_date(20_804), "2026-12-17");
        assert_eq!(super::today().len(), 10);
    }
}
