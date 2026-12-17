mod agent;
mod agent_commands;
mod connect;
mod idle;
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
}

/// Where the vault and settings live. Dev builds get their own folder, so running or
/// testing a dev build can never touch the installed app's vault.
pub(crate) fn data_dir(app: &AppHandle) -> tauri::Result<PathBuf> {
    let dir = app.path().app_data_dir()?;
    if cfg!(debug_assertions) {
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
        exists: state.path.exists(),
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

#[tauri::command]
fn lock(app: AppHandle, state: State<AppState>) {
    lock_now(&app, &state);
}

fn lock_now(app: &AppHandle, state: &AppState) {
    state.vault.lock().unwrap().take();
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
fn validated(mut item: Item) -> CmdResult<Item> {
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
async fn save_item(input: ItemInput, app: AppHandle) -> CmdResult<String> {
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
    write_blocking(app, move |v| v.upsert(item).map_err(|e| e.to_string())).await?;
    Ok(id)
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
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(5));
        let state = app.state::<AppState>();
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
        .setup(|app| {
            let path = data_dir(app.handle())?.join("vault.keyhold");
            if cfg!(debug_assertions)
                && let Some(w) = app.get_webview_window("main")
            {
                let _ = w.set_title("Keyhold (dev)");
            }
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
            agent_commands::agent_status,
            agent_commands::agent_set_enabled,
            agent_commands::agent_connect,
            agent_commands::agent_disconnect,
            agent_commands::agent_copy_snippet,
            agent_commands::agent_list_agents,
            agent_commands::agent_reset_token,
            agent_commands::agent_approve,
            agent_commands::agent_deny,
            agent_commands::agent_remove_grant,
            agent_commands::agent_resume_grant,
            settings_commands::change_master_password,
            settings_commands::export_backup,
            settings_commands::export_csv,
            agent_commands::agent_preset,
            agent_commands::agent_presets
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
