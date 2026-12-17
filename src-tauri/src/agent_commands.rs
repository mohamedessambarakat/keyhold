//! Tauri commands behind the Agent access screen, plus the small settings file that
//! remembers whether agent access is on and which token agents use.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroizing;

use crate::agent::{self, AccessRequest, Activity, AgentCore, Change, ServerHandle};
use crate::connect::{self, AgentInfo, Paths};
use crate::vault::Auth;
use crate::{AppState, CmdResult};

#[derive(Serialize, Deserialize, Default)]
struct Settings {
    enabled: bool,
    /// Not a vault secret: it only lets local agents *use* approved access, and it has to
    /// sit in the agents' own config files anyway. Reset it to cut every agent off.
    token: String,
}

pub struct AgentRuntime {
    core: Arc<AgentCore>,
    server: Mutex<Option<ServerHandle>>,
    settings_path: PathBuf,
    settings: Mutex<Settings>,
    paths: Paths,
}

fn new_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the OS random number generator is unavailable");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl AgentRuntime {
    pub fn new(app: &AppHandle, state: &AppState) -> Result<AgentRuntime, Box<dyn std::error::Error>> {
        let settings_path = crate::data_dir(app)?.join("agent.json");
        let mut settings: Settings =
            fs::read(&settings_path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        if settings.token.is_empty() {
            settings.token = new_token();
        }
        let handle = app.clone();
        let on_change = Box::new(move |change: Change| {
            let _ = handle.emit("agent-changed", ());
            if let (Change::NewRequest, Some(w)) = (change, handle.get_webview_window("main")) {
                let _ = w.request_user_attention(Some(tauri::UserAttentionType::Informational));
            }
        });
        let core = Arc::new(AgentCore::new(
            state.vault.clone(),
            Zeroizing::new(settings.token.clone()),
            agent::DEFAULT_PORT,
            on_change,
            Arc::new(crate::browser::Browser::new(&crate::data_dir(app)?)),
        ));
        let runtime = AgentRuntime {
            core,
            server: Mutex::new(None),
            settings_path,
            settings: Mutex::new(settings),
            paths: Paths::new(app.path().home_dir()?, crate::data_dir(app)?),
        };
        runtime.save_settings()?;
        Ok(runtime)
    }

    /// Starts the server if the user left agent access on last time.
    pub async fn resume(&self) {
        let enabled = self.settings.lock().unwrap().enabled;
        if enabled && let Ok(handle) = agent::start(self.core.clone()).await {
            *self.server.lock().unwrap() = Some(handle);
        }
    }

    fn save_settings(&self) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(&*self.settings.lock().unwrap()).map_err(|e| e.to_string())?;
        connect::write_private(&self.settings_path, &json)
    }

    /// Switches agent access on if it's off. Returns whether it was just turned on.
    pub async fn ensure_enabled(&self) -> CmdResult<bool> {
        if self.server.lock().unwrap().is_some() {
            return Ok(false);
        }
        let handle = agent::start(self.core.clone()).await?;
        *self.server.lock().unwrap() = Some(handle);
        self.settings.lock().unwrap().enabled = true;
        self.save_settings()?;
        Ok(true)
    }

    fn token(&self) -> String {
        self.settings.lock().unwrap().token.clone()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantView {
    id: String,
    name: String,
    host: String,
    auth: Auth,
    item_id: String,
    login: String,
    paused: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatus {
    enabled: bool,
    running: bool,
    url: String,
    pending: Vec<AccessRequest>,
    fills: Vec<agent::FillRequest>,
    grants: Vec<GrantView>,
    activity: Vec<Activity>,
}

/// Which agents are installed and connected. Separate from the status because detecting
/// Claude Code runs `claude --version`, too slow to repeat on every agent request.
#[tauri::command]
pub async fn agent_list_agents(app: AppHandle) -> CmdResult<Vec<AgentInfo>> {
    tauri::async_runtime::spawn_blocking(move || Ok(connect::list(&app.state::<AgentRuntime>().paths)))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn agent_status(state: State<AppState>, rt: State<AgentRuntime>) -> AgentStatus {
    {
        let grants = match state.vault.lock().unwrap().as_ref() {
            Some(v) => v
                .grants()
                .iter()
                .map(|g| GrantView {
                    id: g.id.clone(),
                    name: g.name.clone(),
                    host: g.host.clone(),
                    auth: g.auth.clone(),
                    item_id: g.item_id.clone(),
                    login: v.item(&g.item_id).map(|i| i.title.clone()).unwrap_or_default(),
                    paused: g.paused,
                })
                .collect(),
            None => Vec::new(),
        };
        AgentStatus {
            enabled: rt.settings.lock().unwrap().enabled,
            running: rt.server.lock().unwrap().is_some(),
            url: rt.core.url(),
            pending: rt.core.pending(),
            fills: rt.core.fill_requests(),
            grants,
            activity: rt.core.activity(),
        }
    }
}

#[tauri::command]
pub async fn agent_set_enabled(enabled: bool, rt: State<'_, AgentRuntime>) -> CmdResult<()> {
    if enabled {
        if rt.server.lock().unwrap().is_none() {
            let handle = agent::start(rt.core.clone()).await?;
            *rt.server.lock().unwrap() = Some(handle);
        }
    } else {
        // Dropping the handle shuts the server down; the browser goes with it.
        rt.server.lock().unwrap().take();
        rt.core.close_browser();
    }
    rt.settings.lock().unwrap().enabled = enabled;
    rt.save_settings()
}

#[tauri::command]
pub async fn agent_connect(id: String, app: AppHandle) -> CmdResult<()> {
    tauri::async_runtime::spawn_blocking(move || {
        let rt = app.state::<AgentRuntime>();
        connect::connect(&rt.paths, &id, &rt.core.url(), &rt.token())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn agent_disconnect(id: String, app: AppHandle) -> CmdResult<()> {
    tauri::async_runtime::spawn_blocking(move || connect::disconnect(&app.state::<AgentRuntime>().paths, &id))
        .await
        .map_err(|e| e.to_string())?
}

/// Copies the setup snippet for agents Keyhold can't configure itself.
#[tauri::command]
pub fn agent_copy_snippet(app: AppHandle, rt: State<AgentRuntime>) -> CmdResult<()> {
    use tauri_plugin_clipboard_manager::ClipboardExt;
    app.clipboard().write_secret(connect::snippet(&rt.core.url(), &rt.token())).map_err(|e| e.to_string())
}

/// Cuts off every agent, then reconnects the ones Keyhold set up itself with the new token.
#[tauri::command]
pub async fn agent_reset_token(app: AppHandle) -> CmdResult<()> {
    tauri::async_runtime::spawn_blocking(move || {
        let rt = app.state::<AgentRuntime>();
        let token = new_token();
        rt.settings.lock().unwrap().token = token.clone();
        rt.save_settings()?;
        rt.core.set_token(Zeroizing::new(token.clone()));
        let mut failed = Vec::new();
        for a in connect::list(&rt.paths).into_iter().filter(|a| a.connected) {
            if connect::connect(&rt.paths, a.id, &rt.core.url(), &token).is_err() {
                failed.push(a.name);
            }
        }
        if failed.is_empty() {
            Ok(())
        } else {
            Err(format!("New token set, but couldn't update {}. Reconnect it.", failed.join(", ")))
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveInput {
    request_id: Option<String>,
    name: String,
    item_id: String,
    host: String,
    auth: Auth,
}

#[tauri::command]
pub fn agent_approve(input: ApproveInput, state: State<AppState>, rt: State<AgentRuntime>) -> CmdResult<()> {
    let auth = match input.auth {
        Auth::Header { name } => agent::parse_auth(&format!("header:{name}"))?,
        Auth::Query { name } => agent::parse_auth(&format!("query:{name}"))?,
        other => other,
    };
    let grant = agent::new_grant(&input.name, &input.item_id, &input.host, auth)?;
    state.with_vault(|v| v.add_grant(grant).map_err(|e| e.to_string()))?;
    if let Some(id) = input.request_id {
        rt.core.take_pending(&id);
    }
    Ok(())
}

/// Allow or decline one website login on the page shown to the user.
#[tauri::command]
pub fn agent_answer_fill(id: String, allow: bool, rt: State<AgentRuntime>) {
    rt.core.answer_fill(&id, allow);
}

/// Closes Keyhold's browser, e.g. when the vault locks.
pub fn close_browser(app: &AppHandle) {
    if let Some(rt) = app.try_state::<AgentRuntime>() {
        rt.core.close_browser();
    }
}

#[tauri::command]
pub fn agent_deny(request_id: String, rt: State<AgentRuntime>) {
    rt.core.deny(&request_id);
}

/// The user reviewed a paused access and lets agents use it again.
#[tauri::command]
pub fn agent_resume_grant(id: String, state: State<AppState>) -> CmdResult<()> {
    state.with_vault(|v| v.set_grant_paused(&id, false).map_err(|e| e.to_string()))
}

#[tauri::command]
pub fn agent_remove_grant(id: String, state: State<AppState>) -> CmdResult<()> {
    state.with_vault(|v| v.remove_grant(&id).map_err(|e| e.to_string()))
}

#[derive(Serialize)]
pub struct Preset {
    host: String,
    name: String,
    auth: Auth,
}

/// Logins whose key Keyhold recognizes as being for exactly this host. Safe to preselect:
/// the match comes from Keyhold's own service table, never from what an agent claims.
#[tauri::command]
pub fn agent_matching_logins(host: String, state: State<AppState>) -> CmdResult<Vec<String>> {
    let guard = state.vault.lock().unwrap();
    let vault = guard.as_ref().ok_or("The vault is locked.")?;
    Ok(vault
        .items()
        .iter()
        .filter(|i| matches!(agent::detect_service(&i.password, &i.url), agent::Detection::Service { host: h, .. } if h == host))
        .map(|i| i.id.clone())
        .collect())
}

/// The services Keyhold knows, for the "Which service?" picker.
#[tauri::command]
pub fn agent_presets() -> Vec<agent::Preset> {
    agent::presets()
}

/// Fills the Add access form once the user has typed a host.
#[tauri::command]
pub fn agent_preset(host: String) -> CmdResult<Preset> {
    let host = agent::normalize_host(&host)?;
    let (name, auth) = agent::preset_for(&host);
    Ok(Preset { host, name, auth })
}
