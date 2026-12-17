mod agent;
mod agent_commands;
mod browser;
mod connect;
mod generator;
mod idle;
mod import;
mod settings_commands;
mod totp;
mod vault;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_clipboard_manager::ClipboardExt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use vault::{Item, Vault};

const AUTO_LOCK_AFTER: Duration = Duration::from_secs(5 * 60);
const CLIPBOARD_CLEAR_AFTER: Duration = Duration::from_secs(30);

pub(crate) struct AppState {
    path: PathBuf,
    /// Shared with the agent server, which reads approved credentials from it.
    pub(crate) vault: Arc<Mutex<Option<Vault>>>,
    last_activity: Mutex<Instant>,
    /// What Keyhold last put on the clipboard and a counter per copy, so a timer only
    /// ever clears its own copy, never a newer one or something the user copied.
    copied: Mutex<(u64, Option<Zeroizing<String>>)>,
}

pub(crate) type CmdResult<T> = Result<T, String>;

impl AppState {
    fn touch(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }

    /// Runs `f` on the unlocked vault and counts as activity.
    pub(crate) fn with_vault<T>(&self, f: impl FnOnce(&mut Vault) -> CmdResult<T>) -> CmdResult<T> {
        self.touch();
        let mut guard = self.vault.lock().unwrap();
        let vault = guard.as_mut().ok_or("The vault is locked.")?;
        f(vault)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    exists: bool,
    unlocked: bool,
    path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ItemSummary {
    id: String,
    title: String,
    username: String,
    url: String,
    has_totp: bool,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ItemInput {
    id: Option<String>,
    title: String,
    username: String,
    password: String,
    url: String,
    totp: String,
    notes: String,
    /// Let agents use this login's key. `None` leaves its current agent access alone.
    #[serde(default)]
    #[zeroize(skip)]
    share_with_agents: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SaveResult {
    id: String,
    /// The name agents use for this login, when it's shared.
    shared_as: Option<String>,
    /// Sharing the first key switched agent access on.
    agent_access_turned_on: bool,
}

/// Where the vault and settings live. Dev builds get their own folder, so running or
/// testing a dev build can never touch the installed app's vault. Dev builds also accept
/// `KEYHOLD_DATA_DIR`, so end-to-end tests run on a throwaway vault.
pub(crate) fn data_dir(app: &AppHandle) -> tauri::Result<PathBuf> {
    let dir = app.path().app_data_dir()?;
    if cfg!(debug_assertions) {
        if let Some(custom) = std::env::var_os("KEYHOLD_DATA_DIR").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(custom));
        }
        let name = format!("{}.dev", dir.file_name().and_then(|n| n.to_str()).unwrap_or("keyhold"));
        Ok(dir.with_file_name(name))
    } else {
        Ok(dir)
    }
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[tauri::command]
fn status(state: State<AppState>) -> Status {
    Status {
        exists: vault::exists(&state.path),
        unlocked: state.vault.lock().unwrap().is_some(),
        path: state.path.display().to_string(),
    }
}

#[tauri::command]
async fn create_vault(password: String, state: State<'_, AppState>) -> CmdResult<()> {
    let password = Zeroizing::new(password);
    let path = state.path.clone();
    // Argon2id takes a noticeable moment; keep it off the UI thread.
    let vault = tauri::async_runtime::spawn_blocking(move || Vault::create(&path, &password))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    // Touch first, or the auto-lock thread could see an old idle time and relock at once.
    state.touch();
    *state.vault.lock().unwrap() = Some(vault);
    Ok(())
}

#[tauri::command]
async fn unlock(password: String, state: State<'_, AppState>) -> CmdResult<()> {
    let password = Zeroizing::new(password);
    let path = state.path.clone();
    let vault = tauri::async_runtime::spawn_blocking(move || Vault::open(&path, &password))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    // Touch first, or the auto-lock thread could see an old idle time and relock at once.
    state.touch();
    *state.vault.lock().unwrap() = Some(vault);
    Ok(())
}

/// Closing Keyhold's browser can take a moment, so this stays off the UI thread.
#[tauri::command]
async fn lock(app: AppHandle) -> CmdResult<()> {
    tauri::async_runtime::spawn_blocking(move || lock_now(&app, &app.state::<AppState>()))
        .await
        .map_err(|e| e.to_string())
}

/// Locks the vault and ends everything that depends on it: Keyhold's browser and anything
/// Keyhold put on the clipboard. Also used before Keyhold quits or restarts for an update.
pub(crate) fn lock_now(app: &AppHandle, state: &AppState) {
    state.vault.lock().unwrap().take();
    // Logged-in sessions in Keyhold's browser shouldn't outlive the unlocked vault.
    agent_commands::close_browser(app);
    clear_clipboard_if_ours(app, state, None);
    let _ = app.emit("locked", ());
}

#[tauri::command]
fn list_items(state: State<AppState>) -> CmdResult<Vec<ItemSummary>> {
    state.with_vault(|v| {
        let mut items: Vec<ItemSummary> = v
            .items()
            .iter()
            .map(|i| ItemSummary {
                id: i.id.clone(),
                title: i.title.clone(),
                username: i.username.clone(),
                url: i.url.clone(),
                has_totp: !i.totp.is_empty(),
            })
            .collect();
        items.sort_by_key(|i| i.title.to_lowercase());
        Ok(items)
    })
}

#[tauri::command]
fn get_item(id: String, state: State<AppState>) -> CmdResult<Item> {
    state.with_vault(|v| v.item(&id).cloned().ok_or_else(|| "That login no longer exists.".into()))
}

/// The one gate every item passes before it is written, whichever command it came from.
pub(crate) fn validated(mut item: Item) -> CmdResult<Item> {
    item.title = item.title.trim().into();
    item.username = item.username.trim().into();
    item.url = item.url.trim().into();
    item.totp = item.totp.trim().into();
    if item.title.is_empty() {
        return Err("Give the login a name.".into());
    }
    if !item.totp.is_empty() {
        totp::parse(&item.totp)?;
    }
    if uuid::Uuid::parse_str(&item.id).is_err() {
        return Err("That login has an invalid id.".into());
    }
    Ok(item)
}

/// Saving encrypts and fsyncs; do it off the main thread so the window never stalls.
async fn write_blocking<T: Send + 'static>(
    app: AppHandle,
    f: impl FnOnce(&mut Vault) -> CmdResult<T> + Send + 'static,
) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(move || app.state::<AppState>().with_vault(f))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn save_item(input: ItemInput, app: AppHandle) -> CmdResult<SaveResult> {
    let item = validated(Item {
        id: input.id.clone().unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        title: input.title.clone(),
        username: input.username.clone(),
        password: input.password.clone(),
        url: input.url.clone(),
        totp: input.totp.clone(),
        notes: input.notes.clone(),
        updated_at: now_secs(),
    })?;
    let id = item.id.clone();
    // A website password is shared as a login Keyhold types in, only on its own site.
    // What sharing fits this secret: a recognized key goes to its service's API only; a
    // website password can only be typed in by Keyhold on its own site.
    let fit = match agent::detect_service(&item.password, &item.url) {
        agent::Detection::Service { host, name, .. } => {
            let auth = agent::preset_for(&host).1;
            Some((name, host, auth))
        }
        agent::Detection::WebsiteLogin { site: Some(site) } => {
            Some((agent::slug(&crate::browser::login_name(&site)), site, vault::Auth::Website))
        }
        _ => None,
    };
    let share = input.share_with_agents;
    let item_id = id.clone();
    let shared_as = write_blocking(app.clone(), move |v| {
        v.upsert(item).map_err(|e| e.to_string())?;
        let set = |v: &mut Vault, to: Option<(String, String, vault::Auth)>| {
            v.set_item_sharing(&item_id, to.as_ref().map(|(n, h, a)| (n.as_str(), h.as_str(), a.clone())))
                .map_err(|e| e.to_string())
        };
        match share {
            Some(true) => set(v, fit),
            Some(false) => set(v, None),
            // No choice made: keep the switch's access only while it still fits the secret,
            // so replacing a GitHub token with a web password can't keep sending it to the
            // API. A misfit is dropped, never quietly pointed somewhere new.
            None => {
                let stale = v.item_sharing(&item_id).is_some_and(|g| {
                    g.auto && fit.as_ref().is_none_or(|(_, host, auth)| g.host != *host || g.auth != *auth)
                });
                if stale {
                    set(v, None)?;
                }
                Ok(v.item_sharing(&item_id).map(|g| g.name.clone()))
            }
        }
    })
    .await?;
    let agent_access_turned_on = match &shared_as {
        Some(_) => app.state::<agent_commands::AgentRuntime>().ensure_enabled().await?,
        None => false,
    };
    Ok(SaveResult { id, shared_as, agent_access_turned_on })
}

/// A new random password for the login form. Memory only until the user saves it.
#[tauri::command]
fn generate_password(length: usize, symbols: bool) -> CmdResult<String> {
    generator::generate(length, symbols).map(|p| p.to_string())
}

/// What Keyhold makes of a secret as it's typed, for the login form's agent switch.
#[tauri::command]
fn detect_service(password: String, url: String) -> agent::Detection {
    let password = Zeroizing::new(password);
    agent::detect_service(&password, &url)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Sharing {
    name: String,
    host: String,
    paused: bool,
    /// A website login Keyhold types in, rather than an API key.
    website: bool,
    /// Made by the login's switch (as opposed to approved by hand).
    auto: bool,
}

#[tauri::command]
fn item_sharing(id: String, state: State<AppState>) -> CmdResult<Option<Sharing>> {
    let guard = state.vault.lock().unwrap();
    let vault = guard.as_ref().ok_or("The vault is locked.")?;
    Ok(vault.item_sharing(&id).map(|g| Sharing {
        name: g.name.clone(),
        host: g.host.clone(),
        paused: g.paused,
        website: g.auth == vault::Auth::Website,
        auto: g.auto,
    }))
}

#[tauri::command]
async fn delete_item(id: String, app: AppHandle) -> CmdResult<()> {
    write_blocking(app, move |v| v.remove(&id).map(|_| ()).map_err(|e| e.to_string())).await
}

/// Puts a deleted item back exactly as it was (the Undo toast).
#[tauri::command]
async fn restore_item(item: Item, app: AppHandle) -> CmdResult<()> {
    let item = validated(item)?;
    write_blocking(app, move |v| v.upsert(item).map_err(|e| e.to_string())).await
}

#[tauri::command]
fn totp_code(id: String, state: State<AppState>) -> CmdResult<totp::Code> {
    // Codes refresh on a timer, so this deliberately does not count as activity.
    let guard = state.vault.lock().unwrap();
    let vault = guard.as_ref().ok_or("The vault is locked.")?;
    let item = vault.item(&id).ok_or("That login no longer exists.")?;
    totp::code_at(&item.totp, now_secs())
}

/// Copies a field without sending it through the page. Cleared after 30 seconds
/// unless something else has been copied since.
#[tauri::command]
fn copy_field(id: String, field: String, app: AppHandle, state: State<AppState>) -> CmdResult<()> {
    let value = Zeroizing::new(state.with_vault(|v| {
        let item = v.item(&id).ok_or("That login no longer exists.")?;
        match field.as_str() {
            "username" => Ok(item.username.clone()),
            "password" => Ok(item.password.clone()),
            "totp" => Ok(totp::code_at(&item.totp, now_secs())?.code),
            _ => Err("Unknown field.".to_string()),
        }
    })?);
    // write_secret keeps it out of Windows clipboard history and cloud clipboard.
    app.clipboard().write_secret(value.as_str()).map_err(|e| e.to_string())?;
    let generation = {
        let mut copied = state.copied.lock().unwrap();
        copied.0 += 1;
        copied.1 = Some(value);
        copied.0
    };

    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(CLIPBOARD_CLEAR_AFTER);
        clear_clipboard_if_ours(&app, &app.state::<AppState>(), Some(generation));
    });
    Ok(())
}

/// Clears the clipboard if it still holds what Keyhold put there. With `generation`, only
/// that copy counts, so an old timer leaves a newer copy its full 30 seconds.
fn clear_clipboard_if_ours(app: &AppHandle, state: &AppState, generation: Option<u64>) {
    let mut copied = state.copied.lock().unwrap();
    if generation.is_some_and(|g| g != copied.0) {
        return;
    }
    let Some(ours) = copied.1.take() else { return };
    let current = Zeroizing::new(app.clipboard().read_text().unwrap_or_default());
    // Anything else on the clipboard is the user's own copy: leave it alone.
    if *current == *ours {
        let _ = app.clipboard().clear();
    }
}

/// The page reports keyboard and mouse use so auto-lock measures real idle time.
#[tauri::command]
fn activity(state: State<AppState>) {
    state.touch();
}

fn spawn_auto_lock(app: AppHandle) {
    const TICK: Duration = Duration::from_secs(2);
    let mut last_tick = SystemTime::now();
    std::thread::spawn(move || loop {
        std::thread::sleep(TICK);
        let state = app.state::<AppState>();
        // Coming back from sleep locks at once: neither idle clock reliably counts the time
        // asleep (macOS's doesn't), so a laptop closed after 4 idle minutes would otherwise
        // wake up unlocked.
        let now = SystemTime::now();
        let woke = idle::slept(now.duration_since(last_tick).ok(), TICK);
        last_tick = now;
        if woke && state.vault.lock().unwrap().is_some() {
            lock_now(&app, &state);
            continue;
        }
        // Whole-computer idle time when the OS offers it, so working in other apps (say, next
        // to an agent) keeps the vault open and walking away locks it. Keyhold's own window
        // activity is the fallback.
        let in_app = state.last_activity.lock().unwrap().elapsed();
        let idle = idle::system_idle().map_or(in_app, |sys| sys.min(in_app));
        if idle >= AUTO_LOCK_AFTER && state.vault.lock().unwrap().is_some() {
            lock_now(&app, &state);
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let mut builder = tauri::Builder::default();
    // Two copies would each hold their own item list and overwrite each other's saves. Dev
    // builds have their own data folder, so they may run beside the installed app.
    if !cfg!(debug_assertions) {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
        }));
    }
    builder
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let path = data_dir(app.handle())?.join("vault.keyhold");
            // The window is built here rather than from config so a dev build gets its own
            // web view data folder: Windows refuses two differently configured web views on
            // one folder, which would stop a dev build while the installed app is running.
            let config = app.config().app.windows.first().cloned().ok_or("no window config")?;
            let mut window = tauri::WebviewWindowBuilder::from_config(app.handle(), &config)?;
            if cfg!(debug_assertions) {
                window = window.title("Keyhold (dev)").data_directory(data_dir(app.handle())?.join("webview"));
            }
            window.build()?;
            let state = AppState {
                path,
                vault: Arc::new(Mutex::new(None)),
                last_activity: Mutex::new(Instant::now()),
                copied: Mutex::new((0, None)),
            };
            let runtime = agent_commands::AgentRuntime::new(app.handle(), &state)?;
            app.manage(state);
            app.manage(runtime);
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                handle.state::<agent_commands::AgentRuntime>().resume().await;
            });
            spawn_auto_lock(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            create_vault,
            unlock,
            lock,
            list_items,
            get_item,
            save_item,
            delete_item,
            restore_item,
            totp_code,
            copy_field,
            activity,
            detect_service,
            generate_password,
            item_sharing,
            agent_commands::agent_status,
            agent_commands::agent_set_enabled,
            agent_commands::agent_connect,
            agent_commands::agent_disconnect,
            agent_commands::agent_copy_snippet,
            agent_commands::agent_list_agents,
            agent_commands::agent_reset_token,
            agent_commands::agent_approve,
            agent_commands::agent_deny,
            agent_commands::agent_answer_fill,
            agent_commands::agent_remove_grant,
            agent_commands::agent_resume_grant,
            settings_commands::change_master_password,
            settings_commands::export_backup,
            settings_commands::export_csv,
            settings_commands::import_csv,
            settings_commands::undo_import,
            settings_commands::check_update,
            settings_commands::install_update,
            agent_commands::agent_preset,
            agent_commands::agent_presets,
            agent_commands::agent_matching_logins
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| {
            // Keyhold's browser, its logged-in sessions and copied secrets never outlive Keyhold.
            // This runs on ExitRequested: by Exit the clipboard plugin has already let go of
            // the clipboard, and touching it then panics.
            match event {
                tauri::RunEvent::ExitRequested { .. } => lock_now(app, &app.state::<AppState>()),
                tauri::RunEvent::Exit => agent_commands::close_browser(app),
                _ => {}
            }
        });
}
