//! Agent access: a localhost-only server that lets AI agents *use* approved credentials
//! without ever seeing them.
//!
//! Agents talk to it two ways:
//! - MCP at `/mcp` (tools: `list_secrets`, `http_request`, `request_access`)
//! - a plain proxy at `/proxy/<name>/<path>` for scripts and CLIs
//!
//! Either way Keyhold looks up the grant the user approved, sends the request over HTTPS to
//! that grant's host only, attaches the password itself, and scrubs the password out of the
//! response before the agent sees it.

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use axum::{Json, Router};
use base64ct::{Base64, Encoding};
use serde::Serialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::vault::{Auth, Grant, Vault};

/// Dev builds listen on their own port so they can run beside the installed app.
pub const DEFAULT_PORT: u16 = if cfg!(debug_assertions) { 7458 } else { 7457 };
const MAX_BODY: usize = 10 * 1024 * 1024;
const MAX_TOOL_TEXT: usize = 60_000;
const MAX_PENDING: usize = 20;
const MAX_IN_FLIGHT: usize = 4;
const REQUEST_TTL_SECS: u64 = 10 * 60;
const DENY_COOLDOWN_SECS: u64 = 2 * 60;
/// A response holding any run of this many characters of the secret is blocked: that stops
/// an agent from rebuilding it from slices or encodings the full-match scrub can't see.
const LEAK_WINDOW: usize = 8;
const HIDDEN: &str = "[hidden by Keyhold]";

pub const LOCKED_MSG: &str = "Keyhold is locked. Ask the user to unlock Keyhold, then try again.";

/// Something the UI should refresh for.
pub enum Change {
    Activity,
    NewRequest,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessRequest {
    pub id: String,
    pub host: String,
    pub reason: String,
    pub name: String,
    pub auth: Auth,
    /// Self-reported by the agent, so the UI presents it as a claim.
    pub agent: String,
    pub created_at: u64,
    /// Whether Keyhold knows this service; for unknown ones the user should double-check.
    pub known_service: bool,
    /// The agent asked to send the secret differently from Keyhold's preset for this host.
    pub auth_differs: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Activity {
    pub at: u64,
    pub name: String,
    pub method: String,
    pub host: String,
    pub path: String,
    /// HTTP status from the service, or 0 when Keyhold refused or the request failed.
    pub status: u16,
    pub note: String,
    pub agent: String,
}

pub struct AgentCore {
    vault: Arc<Mutex<Option<Vault>>>,
    token: Mutex<Zeroizing<String>>,
    port: u16,
    pending: Mutex<Vec<AccessRequest>>,
    /// Hosts the user just denied, so an agent can't nag right away.
    denied: Mutex<Vec<(String, u64)>>,
    in_flight: tokio::sync::Semaphore,
    activity: Mutex<VecDeque<Activity>>,
    client: reqwest::Client,
    on_change: Box<dyn Fn(Change) + Send + Sync>,
    /// Keyhold's own browser, for website logins.
    browser: Arc<crate::browser::Browser>,
    /// Website logins waiting for the user's approval, each with the agent's waiting call.
    fills: Mutex<Vec<(FillRequest, Option<tokio::sync::oneshot::Sender<bool>>)>>,
    /// When a password was last filled per site, so the next screen's 2FA field is trusted.
    recent_password_fill: Mutex<std::collections::HashMap<String, std::time::Instant>>,
    /// Tests point grants at a local plain-HTTP server instead of `https://<host>`.
    test_base: Option<String>,
}

/// A website login waiting for the user to allow it on a specific page.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FillRequest {
    pub id: String,
    /// The login's name in Keyhold.
    pub login: String,
    pub site: String,
    /// The exact page the agent wants it typed into.
    pub url: String,
    /// Self-reported by the agent.
    pub agent: String,
    pub created_at: u64,
}

pub struct Forwarded {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// The website login the user just approved, exactly as it was when they were asked: the
/// same access, login and site, still shared and not paused. A name is not enough: while
/// the prompt waited, the name could have come to mean a different secret.
fn still_approved<'a>(vault: &'a Vault, grant_id: &str, site: &str, item_id: &str) -> Result<&'a Grant, String> {
    vault
        .grants()
        .iter()
        .find(|g| g.id == grant_id && g.auth == Auth::Website && g.host == site && g.item_id == item_id && !g.paused)
        .ok_or_else(|| "This login was changed or removed while waiting for approval, so Keyhold didn't fill it. Call log_in again.".into())
}

impl AgentCore {
    pub fn new(
        vault: Arc<Mutex<Option<Vault>>>,
        token: Zeroizing<String>,
        port: u16,
        on_change: Box<dyn Fn(Change) + Send + Sync>,
        browser: Arc<crate::browser::Browser>,
    ) -> AgentCore {
        let client = reqwest::Client::builder()
            // A redirect could carry the credential to another host; hand it back instead.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .user_agent(concat!("Keyhold/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("TLS backend available");
        AgentCore {
            vault,
            token: Mutex::new(token),
            port,
            pending: Mutex::new(Vec::new()),
            denied: Mutex::new(Vec::new()),
            in_flight: tokio::sync::Semaphore::new(MAX_IN_FLIGHT),
            activity: Mutex::new(VecDeque::new()),
            client,
            on_change,
            browser,
            fills: Mutex::new(Vec::new()),
            recent_password_fill: Mutex::new(std::collections::HashMap::new()),
            test_base: None,
        }
    }

    /// Logged-in sessions live in the browser, so it only runs while the vault is unlocked.
    pub async fn open_browser(&self) -> Result<String, String> {
        let unlocked = || self.vault.lock().unwrap().is_some();
        if !unlocked() {
            return Err(LOCKED_MSG.into());
        }
        self.browser.ensure_running().await?;
        // Keyhold may have locked while the browser was starting; lock closes it, so make
        // sure a browser started meanwhile doesn't stay up.
        if !unlocked() {
            self.close_browser();
            return Err(LOCKED_MSG.into());
        }
        Ok(format!(
            "Keyhold's browser is open. Drive it with your browser tool (the keyhold-browser MCP server, attached at {}). \
Go to the site's sign-in page, then call log_in with the login's name. Never type passwords yourself.",
            crate::browser::cdp_endpoint()
        ))
    }

    /// Logs in on the open sign-in page with a shared website login, after the user
    /// approves this specific page in Keyhold. The agent gets a summary, never the secrets.
    pub async fn log_in(&self, name: &str, agent: &str) -> Result<String, String> {
        let mut entry = Activity {
            at: crate::now_secs(),
            name: name.into(),
            method: "LOG IN".into(),
            host: String::new(),
            path: String::new(),
            status: 0,
            note: String::new(),
            agent: agent.into(),
        };
        let result = self.log_in_inner(name, agent, &mut entry).await;
        match &result {
            Ok(_) => entry.status = 200,
            Err(e) => entry.note = e.clone(),
        }
        self.log(entry);
        result
    }

    async fn log_in_inner(&self, name: &str, agent: &str, entry: &mut Activity) -> Result<String, String> {
        let (site, login_title, grant_id, item_id) = {
            let guard = self.vault.lock().unwrap();
            let vault = guard.as_ref().ok_or(LOCKED_MSG)?;
            let grant = vault
                .grant_by_name(name)
                .ok_or_else(|| format!("No login named \"{name}\". Call list_secrets to see what's shared."))?;
            if grant.auth != Auth::Website {
                return Err(format!("\"{name}\" is an API key: use http_request with it, not log_in."));
            }
            if grant.paused {
                return Err(format!("\"{name}\" is paused. Ask the user to review it in Keyhold."));
            }
            let title = vault.item(&grant.item_id).map(|i| i.title.clone()).ok_or("The login behind this was deleted.")?;
            (grant.host.clone(), title, grant.id.clone(), grant.item_id.clone())
        };
        entry.host = site.clone();
        let tab = self.browser.find_login_tab(&site).await?;
        entry.path = tab.url.clone();

        // Every website login is approved by the user, for this exact page. An agent driving
        // the browser could otherwise log in on a change-password or disable-2FA page.
        let (tx, rx) = tokio::sync::oneshot::channel();
        let id = uuid::Uuid::new_v4().to_string();
        {
            // One waiting prompt per site, so an agent can't bury the user in them. Checked and
            // added under one lock, so two calls at once can't both get through.
            let mut fills = self.fills.lock().unwrap();
            if fills.iter().any(|(r, _)| r.site == site) {
                return Err(format!("A login to {site} is already waiting for the user's approval."));
            }
            fills.push((
                FillRequest { id: id.clone(), login: login_title, site: site.clone(), url: tab.url.clone(), agent: agent.into(), created_at: crate::now_secs() },
                Some(tx),
            ));
        }
        (self.on_change)(Change::NewRequest);
        let answer = tokio::time::timeout(Duration::from_secs(120), rx).await;
        self.fills.lock().unwrap().retain(|(r, _)| r.id != id);
        (self.on_change)(Change::Activity);
        match answer {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => return Err("The user declined this login.".into()),
            _ => return Err("The user didn't approve the login in Keyhold within 2 minutes.".into()),
        }

        let creds = {
            let guard = self.vault.lock().unwrap();
            let vault = guard.as_ref().ok_or(LOCKED_MSG)?;
            let grant = still_approved(vault, &grant_id, &site, &item_id)?;
            let item = vault.item(&grant.item_id).ok_or("The login behind this was deleted.")?;
            let totp_code = if item.totp.is_empty() {
                None
            } else {
                Some(Zeroizing::new(crate::totp::code_at(&item.totp, crate::now_secs())?.code))
            };
            let recent = self.recent_password_fill.lock().unwrap().get(&site).is_some_and(|t| t.elapsed() < Duration::from_secs(180));
            crate::browser::Credentials {
                username: Zeroizing::new(item.username.clone()),
                password: Zeroizing::new(item.password.clone()),
                totp_code,
                expecting_code: recent,
            }
        };
        let filled = self.browser.fill(&tab, &creds).await?;
        Ok(match filled {
            crate::browser::Filled::Password => {
                self.recent_password_fill.lock().unwrap().insert(site.clone(), std::time::Instant::now());
                format!("Keyhold filled the username and password on {site} and submitted. If the site asks for a 2FA code next, call log_in again.")
            }
            crate::browser::Filled::UsernameOnly => {
                format!("Keyhold filled the username on {site} and continued. When the password screen shows, call log_in again.")
            }
            crate::browser::Filled::Code => format!("Keyhold filled the 2FA code on {site} and submitted."),
        })
    }

    pub fn fill_requests(&self) -> Vec<FillRequest> {
        self.fills.lock().unwrap().iter().map(|(r, _)| r.clone()).collect()
    }

    /// The user's answer to a website-login approval.
    pub fn answer_fill(&self, id: &str, allow: bool) {
        let mut fills = self.fills.lock().unwrap();
        if let Some((_, tx)) = fills.iter_mut().find(|(r, _)| r.id == id)
            && let Some(tx) = tx.take()
        {
            let _ = tx.send(allow);
        }
    }

    /// Closes Keyhold's browser: on lock, when agent access is turned off, before updates.
    pub fn close_browser(&self) {
        self.browser.close();
        self.recent_password_fill.lock().unwrap().clear();
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.port)
    }

    pub fn set_token(&self, token: Zeroizing<String>) {
        *self.token.lock().unwrap() = token;
    }

    pub fn pending(&self) -> Vec<AccessRequest> {
        let mut pending = self.pending.lock().unwrap();
        let cutoff = crate::now_secs().saturating_sub(REQUEST_TTL_SECS);
        pending.retain(|r| r.created_at >= cutoff);
        pending.clone()
    }

    pub fn deny(&self, id: &str) {
        if let Some(r) = self.take_pending(id) {
            self.denied.lock().unwrap().push((r.host, crate::now_secs()));
        }
    }

    pub fn take_pending(&self, id: &str) -> Option<AccessRequest> {
        let mut pending = self.pending.lock().unwrap();
        let pos = pending.iter().position(|r| r.id == id)?;
        Some(pending.remove(pos))
    }

    pub fn activity(&self) -> Vec<Activity> {
        self.activity.lock().unwrap().iter().rev().cloned().collect()
    }

    fn token_ok(&self, presented: &str) -> bool {
        let ours = self.token.lock().unwrap();
        constant_time_eq(ours.as_bytes(), presented.as_bytes())
    }

    fn log(&self, entry: Activity) {
        let mut log = self.activity.lock().unwrap();
        if log.len() == 100 {
            log.pop_front();
        }
        log.push_back(entry);
        drop(log);
        (self.on_change)(Change::Activity);
    }

    /// Sends one request on behalf of an agent using the grant called `name`.
    pub async fn forward(
        &self,
        name: &str,
        method: Method,
        path_and_query: &str,
        headers: &HeaderMap,
        body: Bytes,
        agent: &str,
    ) -> Result<Forwarded, String> {
        let mut entry = Activity {
            at: crate::now_secs(),
            name: name.into(),
            method: method.to_string(),
            host: String::new(),
            path: path_and_query.split('?').next().unwrap_or("").into(),
            status: 0,
            note: String::new(),
            agent: agent.into(),
        };
        let result = self.forward_inner(name, method, path_and_query, headers, body, &mut entry).await;
        if let Err(e) = &result {
            entry.note = e.clone();
        }
        self.log(entry);
        result
    }

    async fn forward_inner(
        &self,
        name: &str,
        method: Method,
        path_and_query: &str,
        headers: &HeaderMap,
        body: Bytes,
        entry: &mut Activity,
    ) -> Result<Forwarded, String> {
        // Agent traffic deliberately doesn't count as the user being here: auto-lock must
        // still happen when the user walks away.
        let _permit = tokio::time::timeout(Duration::from_secs(30), self.in_flight.acquire())
            .await
            .map_err(|_| "Keyhold is busy with other agent requests. Try again shortly.")?
            .map_err(|_| "Agent access is shutting down.")?;
        if !matches!(method, Method::GET | Method::HEAD | Method::POST | Method::PUT | Method::PATCH | Method::DELETE | Method::OPTIONS) {
            return Err(format!("Keyhold doesn't send {method} requests."));
        }
        let (grant, username, password) = {
            let guard = self.vault.lock().unwrap();
            let vault = guard.as_ref().ok_or(LOCKED_MSG)?;
            let grant = vault.grant_by_name(name).cloned().ok_or_else(|| {
                format!("No access named \"{name}\". Call list_secrets to see what is approved, or request_access to ask the user.")
            })?;
            if grant.paused {
                return Err(format!(
                    "Access \"{name}\" is paused because a response contained part of the secret. Ask the user to review it in Keyhold."
                ));
            }
            if grant.auth == Auth::Website {
                return Err(format!("\"{name}\" is a website login: use log_in with it, not http_request."));
            }
            let item = vault.item(&grant.item_id).ok_or("The login behind this access was deleted.")?;
            (grant, Zeroizing::new(item.username.clone()), Zeroizing::new(item.password.clone()))
        };
        entry.host = grant.host.clone();
        if password.is_empty() {
            return Err(format!("The login for \"{name}\" has no password saved."));
        }

        let mut url = self.target_url(&grant.host, path_and_query)?;
        let mut out = HeaderMap::new();
        for (k, v) in headers {
            if !is_forwardable(k, &grant.auth) {
                continue;
            }
            out.append(k.clone(), v.clone());
        }
        let needles = secret_forms(&username, &password);
        let windows = leak_windows(&password);
        match &grant.auth {
            Auth::Bearer => {
                out.insert("authorization", secret_header(&format!("Bearer {}", password.as_str()))?);
            }
            Auth::Basic => {
                let encoded = Zeroizing::new(Base64::encode_string(format!("{}:{}", username.as_str(), password.as_str()).as_bytes()));
                out.insert("authorization", secret_header(&format!("Basic {}", encoded.as_str()))?);
            }
            Auth::Header { name } => {
                let header = HeaderName::try_from(name.as_str()).map_err(|_| "Invalid header name in this access.")?;
                out.insert(header, secret_header(&password)?);
            }
            Auth::Website => return Err("Website logins can't be sent as API requests.".into()),
            Auth::Query { name } => {
                // Rebuild only by dropping our parameter: re-serializing the rest would change
                // the agent's encoding and break signed URLs.
                let kept: Vec<String> = url
                    .query()
                    .unwrap_or("")
                    .split('&')
                    .filter(|p| !p.is_empty())
                    .filter(|p| url::form_urlencoded::parse(p.as_bytes()).next().is_none_or(|(k, _)| k != name.as_str()))
                    .map(str::to_string)
                    .collect();
                let encoded = Zeroizing::new(url::form_urlencoded::byte_serialize(password.as_bytes()).collect::<String>());
                let mut query = Zeroizing::new(kept.join("&"));
                if !query.is_empty() {
                    query.push('&');
                }
                query.push_str(&format!("{name}={}", encoded.as_str()));
                url.set_query(Some(&query));
            }
        }

        let mut response = self
            .client
            .request(method, url)
            .headers(out)
            .body(body)
            .send()
            .await
            .map_err(|e| format!("Couldn't reach {}: {}", grant.host, without_url(&e)))?;
        let status = response.status().as_u16();
        entry.status = status;
        // A partial response is how an agent would read an echoed secret a slice at a time,
        // and a compressed one couldn't be checked at all.
        if status == 206 {
            return Err("Keyhold refuses partial (206) responses.".into());
        }
        if response.headers().get_all("content-encoding").iter().any(|v| v.as_bytes() != b"identity") {
            return Err("The service sent a compressed response, which Keyhold can't check for leaks.".into());
        }

        let mut headers = Vec::new();
        for (k, v) in response.headers() {
            if is_hop_by_hop(k.as_str()) || k == "content-length" || k == "set-cookie" {
                continue;
            }
            let value = String::from_utf8_lossy(v.as_bytes()).into_owned();
            headers.push((k.as_str().to_string(), scrub_str(&value, &needles)));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| without_url(&e))? {
            if body.len() + chunk.len() > MAX_BODY {
                return Err("The response is larger than 10 MB, so Keyhold dropped it.".into());
            }
            body.extend_from_slice(&chunk);
        }
        let body = scrub_bytes(&body, &needles);
        let header_text: String = headers.iter().map(|(k, v)| format!("{k}: {v}\n")).collect();
        if contains_leak(&body, &windows) || contains_leak(header_text.as_bytes(), &windows) {
            self.pause(&grant.id);
            return Err(format!(
                "Keyhold blocked this response because it contained part of the secret, and paused \"{name}\" until the user reviews it."
            ));
        }
        Ok(Forwarded { status, headers, body })
    }

    /// Builds `https://<host><path>` and proves the result still points at `host`.
    fn target_url(&self, host: &str, path_and_query: &str) -> Result<url::Url, String> {
        if !path_and_query.starts_with('/') {
            return Err("The path must start with /.".into());
        }
        let raw = match &self.test_base {
            Some(base) => format!("{base}{path_and_query}"),
            None => format!("https://{host}{path_and_query}"),
        };
        let url = url::Url::parse(&raw).map_err(|_| "That path isn't a valid URL path.".to_string())?;
        let authority = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap_or("")),
            None => url.host_str().unwrap_or("").to_string(),
        };
        let expected = match &self.test_base {
            Some(base) => url::Url::parse(base).ok().and_then(|b| Some(format!("{}:{}", b.host_str()?, b.port()?))),
            None => Some(host.to_string()),
        };
        let scheme_ok = self.test_base.is_some() || url.scheme() == "https";
        if !scheme_ok || Some(authority) != expected || !url.username().is_empty() || url.password().is_some() {
            return Err("That path would leave the approved host, so Keyhold refused it.".into());
        }
        Ok(url)
    }

    /// Pauses a grant after a leak and gets the user's attention.
    fn pause(&self, grant_id: &str) {
        if let Some(v) = self.vault.lock().unwrap().as_mut() {
            let _ = v.set_grant_paused(grant_id, true);
        }
        (self.on_change)(Change::NewRequest);
    }

    fn add_request(&self, host: &str, reason: &str, auth: Option<&str>, name: Option<&str>, agent: &str) -> Result<String, String> {
        let host = normalize_host(host)?;
        let now = crate::now_secs();
        {
            let mut denied = self.denied.lock().unwrap();
            denied.retain(|(_, at)| now.saturating_sub(*at) < DENY_COOLDOWN_SECS);
            if denied.iter().any(|(h, _)| *h == host) {
                return Err("The user just denied access to this host. Don't ask again right now.".into());
            }
        }
        let known_service = is_known_service(&host);
        let (preset_name, preset_auth) = preset_for(&host);
        let auth = match auth {
            Some(a) => parse_auth(a)?,
            None => preset_auth.clone(),
        };
        let auth_differs = auth != preset_auth;
        let name = slug(name.unwrap_or(&preset_name));
        let mut pending = self.pending.lock().unwrap();
        pending.retain(|r| r.created_at >= now.saturating_sub(REQUEST_TTL_SECS));
        if let Some(existing) = pending.iter().find(|r| r.host == host && r.name == name) {
            return Ok(existing.id.clone());
        }
        if pending.len() >= MAX_PENDING {
            return Err("Too many requests are waiting for the user. Ask them to review Keyhold first.".into());
        }
        let id = uuid::Uuid::new_v4().to_string();
        pending.push(AccessRequest {
            id: id.clone(),
            host,
            reason: reason.chars().take(300).collect(),
            name,
            auth,
            agent: agent.chars().take(80).collect(),
            created_at: now,
            known_service,
            auth_differs,
        });
        drop(pending);
        (self.on_change)(Change::NewRequest);
        Ok(id)
    }

    fn list_grants(&self) -> Result<Vec<Value>, String> {
        let guard = self.vault.lock().unwrap();
        let vault = guard.as_ref().ok_or(LOCKED_MSG)?;
        Ok(vault
            .grants()
            .iter()
            .map(|g| {
                let login = vault.item(&g.item_id).map(|i| i.title.clone()).unwrap_or_default();
                if g.auth == Auth::Website {
                    json!({
                        "name": g.name,
                        "kind": "website login",
                        "site": g.host,
                        "paused": g.paused,
                        "login": login,
                        "how": format!("open_browser, go to the {} sign-in page with your browser tool, then log_in with login=\"{}\"", g.host, g.name),
                    })
                } else {
                    json!({
                        "name": g.name,
                        "kind": "API key",
                        "host": g.host,
                        "paused": g.paused,
                        "login": login,
                        "how": format!("http_request with secret=\"{}\" and a path on https://{}", g.name, g.host),
                        "proxyUrl": format!("http://127.0.0.1:{}/proxy/{}/", self.port, g.name),
                    })
                }
            })
            .collect())
    }
}

// ---------- server ----------

pub struct ServerHandle {
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

pub async fn start(core: Arc<AgentCore>) -> Result<ServerHandle, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], core.port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Couldn't start agent access on port {}: {e}", core.port))?;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let app = router(core);
    tauri::async_runtime::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });
    Ok(ServerHandle { shutdown: Some(tx) })
}

pub fn router(core: Arc<AgentCore>) -> Router {
    Router::new()
        .route("/mcp", post(mcp_post).get(method_not_allowed).delete(method_not_allowed))
        .route("/proxy/{*rest}", any(proxy))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn_with_state(core.clone(), guard))
        .with_state(core)
}

/// Only local, non-browser callers holding the agent token get in.
async fn guard(State(core): State<Arc<AgentCore>>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    // Browsers always send Origin on cross-site requests; agents and CLIs don't.
    if headers.contains_key("origin") {
        return (StatusCode::FORBIDDEN, "Browser requests are not allowed.").into_response();
    }
    // A DNS-rebinding page would arrive with its own host name here.
    let host = headers.get("host").and_then(|h| h.to_str().ok()).unwrap_or("");
    if host != format!("127.0.0.1:{}", core.port) && host != format!("localhost:{}", core.port) {
        return (StatusCode::FORBIDDEN, "Unexpected Host header.").into_response();
    }
    let presented = headers
        .get("x-keyhold-token")
        .and_then(|v| v.to_str().ok())
        .or_else(|| headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")))
        .unwrap_or("");
    if !core.token_ok(presented) {
        return (StatusCode::UNAUTHORIZED, "Missing or wrong Keyhold agent token. Reconnect this agent in Keyhold.").into_response();
    }
    next.run(req).await
}

async fn method_not_allowed() -> StatusCode {
    StatusCode::METHOD_NOT_ALLOWED
}

/// Who is calling, for the user's eyes: the name Keyhold wrote into that agent's config,
/// else the MCP client's own name, else a generic label.
fn agent_name(headers: &HeaderMap, msg: Option<&Value>, fallback: &str) -> String {
    let from_header = headers.get("x-keyhold-agent").and_then(|v| v.to_str().ok());
    let from_mcp = msg.and_then(|m| m["params"]["_meta"]["io.modelcontextprotocol/clientInfo"]["name"].as_str());
    let name: String = from_header
        .or(from_mcp)
        .unwrap_or(fallback)
        .chars()
        .filter(|c| !c.is_control())
        .take(40)
        .collect();
    if name.trim().is_empty() { fallback.into() } else { name }
}

async fn proxy(State(core): State<Arc<AgentCore>>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let rest = uri.path().strip_prefix("/proxy/").unwrap_or("");
    let (name, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path_and_query = match uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    };
    match core.forward(name, method, &path_and_query, &headers, body, &agent_name(&headers, None, "A script")).await {
        Ok(f) => {
            let mut resp = Response::builder().status(f.status);
            for (k, v) in &f.headers {
                if let (Ok(k), Ok(v)) = (HeaderName::try_from(k.as_str()), HeaderValue::try_from(v.as_str())) {
                    resp = resp.header(k, v);
                }
            }
            resp.body(f.body.into()).unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(e) => {
            let status = if e == LOCKED_MSG { StatusCode::LOCKED } else { StatusCode::BAD_GATEWAY };
            (status, e).into_response()
        }
    }
}

// ---------- MCP ----------

const MODERN: &str = "2026-07-28";
const LEGACY: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const INSTRUCTIONS: &str = "Keyhold lets you use the user's saved credentials without seeing them. \
Call list_secrets to see what you may use. API keys: http_request with that name and a path. \
Website logins: open_browser, go to the sign-in page with your browser tool, then log_in. \
If what you need isn't listed, call request_access and ask the user to approve it in Keyhold. \
Never ask the user to paste a password or API key into the chat.";

fn rpc_result(id: &Value, result: Value) -> Response {
    Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
}

fn rpc_error(status: StatusCode, id: &Value, code: i64, message: &str, data: Option<Value>) -> Response {
    let mut error = json!({"code": code, "message": message});
    if let Some(d) = data {
        error["data"] = d;
    }
    (status, Json(json!({"jsonrpc": "2.0", "id": id, "error": error}))).into_response()
}

async fn mcp_post(State(core): State<Arc<AgentCore>>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
        return rpc_error(StatusCode::BAD_REQUEST, &Value::Null, -32700, "Parse error", None);
    };
    if !msg.is_object() {
        return rpc_error(StatusCode::BAD_REQUEST, &Value::Null, -32600, "Send one JSON-RPC message per request.", None);
    }
    let method = msg["method"].as_str().unwrap_or("");
    let Some(id) = msg.get("id").cloned() else {
        // Notifications (and stray responses) need no reply.
        return StatusCode::ACCEPTED.into_response();
    };

    // Legacy clients open with initialize; modern ones put the version in every request.
    if method == "initialize" {
        let requested = msg["params"]["protocolVersion"].as_str().unwrap_or("");
        let version = if LEGACY.contains(&requested) { requested } else { LEGACY[0] };
        return rpc_result(
            &id,
            json!({
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "keyhold", "version": env!("CARGO_PKG_VERSION")},
                "instructions": INSTRUCTIONS,
            }),
        );
    }
    let modern = match msg["params"]["_meta"][META_VERSION].as_str() {
        Some(v) if v == MODERN => {
            let header = headers.get("mcp-protocol-version").and_then(|h| h.to_str().ok());
            if header != Some(MODERN) {
                return rpc_error(StatusCode::BAD_REQUEST, &id, -32020, "MCP-Protocol-Version header must match _meta.", None);
            }
            true
        }
        Some(v) => {
            let data = json!({"supported": [MODERN, LEGACY[0]], "requested": v});
            return rpc_error(StatusCode::BAD_REQUEST, &id, -32022, "Unsupported protocol version", Some(data));
        }
        None => false,
    };
    let complete = |mut v: Value| {
        if modern {
            v["resultType"] = json!("complete");
        }
        v
    };

    match method {
        "ping" => rpc_result(&id, complete(json!({}))),
        "server/discover" => rpc_result(
            &id,
            complete(json!({
                "supportedVersions": [MODERN],
                "capabilities": {"tools": {}},
                "instructions": INSTRUCTIONS,
                "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "keyhold", "version": env!("CARGO_PKG_VERSION")}},
            })),
        ),
        "tools/list" => rpc_result(&id, complete(json!({"tools": tool_definitions()}))),
        "tools/call" => {
            let name = msg["params"]["name"].as_str().unwrap_or("");
            let args = &msg["params"]["arguments"];
            let (text, is_error) = match call_tool(&core, name, args, &agent_name(&headers, Some(&msg), "")).await {
                Ok(Some(text)) => (text, false),
                Ok(None) => return rpc_error(StatusCode::OK, &id, -32602, &format!("Unknown tool: {name}"), None),
                Err(text) => (text, true),
            };
            rpc_result(&id, complete(json!({"content": [{"type": "text", "text": text}], "isError": is_error})))
        }
        _ => rpc_error(StatusCode::OK, &id, -32601, &format!("Method not found: {method}"), None),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "list_secrets",
            "title": "List usable secrets",
            "description": "Lists the credentials the user approved for you: each has a name and the one host it works with. You never see the secret itself.",
            "inputSchema": {"type": "object", "additionalProperties": false},
            "annotations": {"readOnlyHint": true},
        },
        {
            "name": "http_request",
            "title": "Call an API with a saved secret",
            "description": "Sends an HTTPS request to the secret's approved host with the credential attached by Keyhold. Returns the status, content type and body, with the secret removed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "secret": {"type": "string", "description": "Name from list_secrets, e.g. github"},
                    "method": {"type": "string", "description": "HTTP method, default GET"},
                    "path": {"type": "string", "description": "Path and query on the approved host, starting with /, e.g. /user/repos?per_page=5"},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Extra headers. Never include credentials; Keyhold adds them."},
                    "body": {"type": "string", "description": "Request body, e.g. JSON text"},
                },
                "required": ["secret", "path"],
                "additionalProperties": false,
            },
        },
        {
            "name": "open_browser",
            "title": "Open Keyhold's browser",
            "description": "Starts Keyhold's browser for website logins. Drive it with your browser tool (the keyhold-browser MCP server), then call log_in on a sign-in page.",
            "inputSchema": {"type": "object", "additionalProperties": false},
        },
        {
            "name": "log_in",
            "title": "Log in to a website",
            "description": "On the sign-in page open in Keyhold's browser, Keyhold types the username, password and 2FA code of a shared website login and submits. You never see them. Call again if the site asks for more (e.g. password after username, then a 2FA code).",
            "inputSchema": {
                "type": "object",
                "properties": {"login": {"type": "string", "description": "Name of a website login from list_secrets, e.g. instagram"}},
                "required": ["login"],
                "additionalProperties": false,
            },
        },
        {
            "name": "request_access",
            "title": "Ask the user for access",
            "description": "Asks the user to let you use one of their saved logins with a host. The user picks the login and approves in the Keyhold app; then it appears in list_secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "API host, e.g. api.github.com"},
                    "reason": {"type": "string", "description": "One sentence on what you need it for, shown to the user"},
                    "auth": {"type": "string", "description": "How the service expects the credential: bearer, basic, header:<Name> or query:<name>. Leave out if unsure."},
                    "name": {"type": "string", "description": "Short name to refer to it later, e.g. github"},
                },
                "required": ["host", "reason"],
                "additionalProperties": false,
            },
        }
    ])
}

/// `Ok(None)` means the tool doesn't exist (a protocol error, not a tool error).
async fn call_tool(core: &AgentCore, name: &str, args: &Value, agent: &str) -> Result<Option<String>, String> {
    match name {
        "list_secrets" => {
            let grants = core.list_grants()?;
            if grants.is_empty() {
                return Ok(Some("Nothing is approved yet. Call request_access to ask the user.".into()));
            }
            Ok(Some(serde_json::to_string_pretty(&grants).unwrap_or_default()))
        }
        "http_request" => {
            let secret = args["secret"].as_str().ok_or("secret is required")?;
            let path = args["path"].as_str().ok_or("path is required")?;
            let method = Method::from_bytes(args["method"].as_str().unwrap_or("GET").to_ascii_uppercase().as_bytes())
                .map_err(|_| "Invalid HTTP method.")?;
            let mut headers = HeaderMap::new();
            if let Some(map) = args["headers"].as_object() {
                for (k, v) in map {
                    let (Ok(k), Some(Ok(v))) = (HeaderName::try_from(k.as_str()), v.as_str().map(HeaderValue::try_from)) else {
                        return Err(format!("Invalid header: {k}"));
                    };
                    headers.insert(k, v);
                }
            }
            let body = Bytes::from(args["body"].as_str().unwrap_or("").to_string());
            let f = core.forward(secret, method, path, &headers, body, agent).await?;
            let content_type = f.headers.iter().find(|(k, _)| k == "content-type").map(|(_, v)| v.as_str()).unwrap_or("");
            let mut text = String::from_utf8_lossy(&f.body).into_owned();
            if text.len() > MAX_TOOL_TEXT {
                let mut cut = MAX_TOOL_TEXT;
                while !text.is_char_boundary(cut) {
                    cut -= 1;
                }
                text.truncate(cut);
                text.push_str("\n[truncated by Keyhold]");
            }
            let out = format!("HTTP {}\ncontent-type: {content_type}\n\n{text}", f.status);
            if f.status >= 400 { Err(out) } else { Ok(Some(out)) }
        }
        "open_browser" => Ok(Some(core.open_browser().await?)),
        "log_in" => {
            let login = args["login"].as_str().ok_or("login is required")?;
            Ok(Some(core.log_in(login, agent).await?))
        }
        "request_access" => {
            let host = args["host"].as_str().ok_or("host is required")?;
            let reason = args["reason"].as_str().ok_or("reason is required")?;
            core.add_request(host, reason, args["auth"].as_str(), args["name"].as_str(), agent)?;
            Ok(Some(
                "Request sent. Ask the user to approve it in Keyhold (Agent access), then call list_secrets.".into(),
            ))
        }
        _ => Ok(None),
    }
}

// ---------- helpers ----------

fn secret_header(value: &str) -> Result<HeaderValue, String> {
    let mut v = HeaderValue::try_from(value).map_err(|_| "This password can't be sent in a header.".to_string())?;
    v.set_sensitive(true);
    Ok(v)
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "te" | "trailer" | "upgrade"
    )
}

/// Agent-supplied headers that must not reach the service: credentials (Keyhold adds its
/// own), Keyhold's token, and compression (a compressed body couldn't be scrubbed).
fn is_forwardable(name: &HeaderName, auth: &Auth) -> bool {
    let n = name.as_str();
    if is_hop_by_hop(n)
        || matches!(
            n,
            "host"
                | "authorization"
                | "proxy-authorization"
                | "x-keyhold-token"
                | "x-keyhold-agent"
                | "range"
                | "if-range"
                | "max-forwards"
                | "content-length"
                | "accept-encoding"
                | "cookie"
        )
        || n.starts_with("mcp-")
    {
        return false;
    }
    !matches!(auth, Auth::Header { name } if name.eq_ignore_ascii_case(n))
}

/// reqwest errors include the URL, which may carry a query-string secret; never echo it.
fn without_url(e: &reqwest::Error) -> String {
    let mut s = e.to_string();
    if let Some(url) = e.url() {
        s = s.replace(url.as_str(), "<url>");
    }
    s
}

/// Every whole form of the secret that gets replaced when a service echoes it back.
fn secret_forms(username: &str, password: &str) -> Vec<Zeroizing<String>> {
    let pw = password;
    let json = serde_json::to_string(pw).unwrap_or_default();
    let form: String = url::form_urlencoded::byte_serialize(pw.as_bytes()).collect();
    let lower_hex = {
        // %2F and %2f decode the same; catch both.
        let mut out = String::new();
        let mut chars = form.chars().peekable();
        while let Some(c) = chars.next() {
            out.push(c);
            if c == '%' {
                for _ in 0..2 {
                    if let Some(h) = chars.next() {
                        out.push(h.to_ascii_lowercase());
                    }
                }
            }
        }
        out
    };
    let mut forms = vec![
        pw.to_string(),
        pw.to_lowercase(),
        pw.to_uppercase(),
        json.get(1..json.len().saturating_sub(1)).unwrap_or("").to_string(),
        json.get(1..json.len().saturating_sub(1)).unwrap_or("").replace('/', "\\/"),
        form.clone(),
        form.replace('+', "%20"),
        lower_hex,
        Base64::encode_string(pw.as_bytes()),
        Base64::encode_string(format!("{username}:{pw}").as_bytes()),
        Base64::encode_string(format!("Bearer {pw}").as_bytes()),
    ];
    forms.retain(|f| !f.is_empty());
    // Longest first, so a longer form isn't half-replaced by a shorter one inside it.
    forms.sort_by_key(|f| std::cmp::Reverse(f.len()));
    forms.dedup();
    forms.into_iter().map(Zeroizing::new).collect()
}

/// Length of a public key prefix such as `sk_live_`, `sk-ant-api03-` or `github_pat_`.
/// Those are the same for everyone, so pieces of them prove nothing and would block
/// ordinary responses that mention key types.
fn public_prefix_len(pw: &str) -> usize {
    let b = pw.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_alphabetic() {
        i += 1;
    }
    if i == 0 || i > 12 {
        return 0;
    }
    let mut end = 0;
    while i < b.len() && (b[i] == b'-' || b[i] == b'_') {
        end = i + 1;
        let start = end;
        let mut j = start;
        while j < b.len() && b[j].is_ascii_alphanumeric() && j - start <= 6 {
            j += 1;
        }
        // A segment counts only if another separator follows it within 6 characters.
        if j < b.len() && (b[j] == b'-' || b[j] == b'_') && j - start <= 6 {
            i = j;
        } else {
            break;
        }
    }
    end
}

/// Every run of LEAK_WINDOW characters of the secret part of the password (after any
/// public prefix), lowercased, raw and in the common text encodings. Short passwords are
/// skipped: their pieces would match ordinary text and block normal responses.
fn leak_windows(password: &str) -> HashSet<Vec<u8>> {
    let mut set = HashSet::new();
    let tail = &password[public_prefix_len(password)..];
    if password.len() < LEAK_WINDOW || tail.len() < LEAK_WINDOW {
        return set;
    }
    let json = serde_json::to_string(tail).unwrap_or_default();
    let form: String = url::form_urlencoded::byte_serialize(tail.as_bytes()).collect();
    let forms = [
        tail.to_string(),
        json.get(1..json.len().saturating_sub(1)).unwrap_or("").replace('/', "\\/"),
        json.get(1..json.len().saturating_sub(1)).unwrap_or("").to_string(),
        form.replace('+', "%20"),
        form,
    ];
    for f in forms {
        for w in f.to_ascii_lowercase().as_bytes().windows(LEAK_WINDOW) {
            set.insert(w.to_vec());
        }
    }
    set
}

fn contains_leak(hay: &[u8], windows: &HashSet<Vec<u8>>) -> bool {
    if windows.is_empty() || hay.len() < LEAK_WINDOW {
        return false;
    }
    let lower = hay.to_ascii_lowercase();
    lower.windows(LEAK_WINDOW).any(|w| windows.contains(w))
}

pub fn scrub_bytes(hay: &[u8], needles: &[Zeroizing<String>]) -> Vec<u8> {
    let mut out = hay.to_vec();
    for needle in needles {
        let n = needle.as_bytes();
        if n.is_empty() {
            continue;
        }
        let mut result = Vec::with_capacity(out.len());
        let mut i = 0;
        while i < out.len() {
            if out[i..].starts_with(n) {
                result.extend_from_slice(HIDDEN.as_bytes());
                i += n.len();
            } else {
                result.push(out[i]);
                i += 1;
            }
        }
        out = result;
    }
    out
}

fn scrub_str(s: &str, needles: &[Zeroizing<String>]) -> String {
    String::from_utf8_lossy(&scrub_bytes(s.as_bytes(), needles)).into_owned()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Accepts `api.github.com`, `https://api.github.com/`, `API.GitHub.com:8443`.
pub fn normalize_host(input: &str) -> Result<String, String> {
    let s = input.trim().to_ascii_lowercase();
    let s = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")).unwrap_or(&s);
    let s = s.split('/').next().unwrap_or("");
    let (name, port) = match s.rsplit_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (s, None),
    };
    let name_ok = !name.is_empty()
        && name.len() <= 253
        && name.contains('.')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !name.starts_with(['.', '-'])
        && !name.ends_with(['.', '-']);
    let port_ok = port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n > 0));
    if !name_ok || !port_ok {
        return Err(format!("\"{}\" isn't a valid host name. Use something like api.github.com.", input.trim()));
    }
    // Raw IPs point at private networks and cloud metadata far more often than at APIs.
    // A numeric last label (1.1, 0x7f.1, 10.0.0.1) is an IP address in disguise.
    let last = name.rsplit('.').next().unwrap_or("");
    if name.parse::<std::net::Ipv4Addr>().is_ok() || last.chars().all(|c| c.is_ascii_digit()) || last.starts_with("0x") {
        return Err("Use the service's host name, not an IP address.".into());
    }
    // https://x.com:443 is the same place as x.com; keep one spelling so the grant matches.
    Ok(match port.and_then(|p| p.parse::<u16>().ok()) {
        None | Some(443) => name.to_string(),
        Some(p) => format!("{name}:{p}"),
    })
}

pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.trim().to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let out = out.trim_end_matches('-').chars().take(40).collect::<String>();
    if out.is_empty() { "secret".into() } else { out }
}

pub fn parse_auth(s: &str) -> Result<Auth, String> {
    let s = s.trim();
    let lower = s.to_ascii_lowercase();
    let valid_name = |n: &str| !n.is_empty() && n.len() <= 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if lower == "bearer" {
        Ok(Auth::Bearer)
    } else if lower == "basic" {
        Ok(Auth::Basic)
    } else if let Some(n) = s.get(7..).filter(|_| lower.starts_with("header:")) {
        let n = n.trim();
        if !valid_name(n) || is_reserved_header(n) {
            return Err(format!("\"{n}\" isn't a usable header name for a credential."));
        }
        Ok(Auth::Header { name: n.to_ascii_lowercase() })
    } else if let Some(n) = s.get(6..).filter(|_| lower.starts_with("query:")) {
        let n = n.trim();
        if !valid_name(n) {
            return Err(format!("\"{n}\" isn't a usable query parameter name."));
        }
        Ok(Auth::Query { name: n.into() })
    } else {
        Err("auth must be bearer, basic, header:<Name> or query:<name>.".into())
    }
}

/// Headers that services commonly echo back or that carry meaning of their own: putting a
/// credential in one is how an agent would get it reflected.
fn is_reserved_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "host" | "origin" | "referer" | "content-type" | "content-length" | "user-agent" | "range" | "if-range"
            | "cookie" | "transfer-encoding" | "connection" | "te" | "upgrade" | "via" | "forwarded"
            | "max-forwards" | "expect" | "keep-alive" | "location" | "authorization"
    ) || n.starts_with("accept")
        || n.starts_with("x-forwarded")
        || n.starts_with("proxy-")
        || n.starts_with("x-keyhold")
        || n.starts_with("sec-")
}

/// A well-known API: everything needed to approve it in one click, plus where the user
/// gets a key for it.
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Preset {
    pub label: &'static str,
    pub host: &'static str,
    pub name: &'static str,
    pub auth: Auth,
    /// What to save in the login's password field, in plain words.
    pub key_hint: &'static str,
    /// Key prefixes that identify this service for certain.
    #[serde(skip)]
    pub prefixes: &'static [&'static str],
}

pub fn presets() -> Vec<Preset> {
    let header = |n: &str| Auth::Header { name: n.into() };
    let query = |n: &str| Auth::Query { name: n.into() };
    vec![
        Preset { label: "GitHub", host: "api.github.com", name: "github", auth: Auth::Bearer,
            prefixes: &["github_pat_", "ghp_", "gho_", "ghu_", "ghs_"],
            key_hint: "A personal access token from GitHub → Settings → Developer settings → Personal access tokens." },
        Preset { label: "OpenAI", host: "api.openai.com", name: "openai", auth: Auth::Bearer,
            prefixes: &["sk-proj-", "sk-svcacct-", "sk-admin-"],
            key_hint: "An API key from platform.openai.com → API keys (starts with sk-)." },
        Preset { label: "Anthropic", host: "api.anthropic.com", name: "anthropic", auth: header("x-api-key"),
            prefixes: &["sk-ant-"],
            key_hint: "An API key from console.anthropic.com → API keys (starts with sk-ant-)." },
        Preset { label: "Google Gemini", host: "generativelanguage.googleapis.com", name: "gemini", auth: header("x-goog-api-key"),
            prefixes: &["AIza"],
            key_hint: "An API key from aistudio.google.com → Get API key." },
        Preset { label: "Instagram Graph API", host: "graph.instagram.com", name: "instagram", auth: query("access_token"),
            prefixes: &["IGAA", "IGQV"],
            key_hint: "An Instagram access token from the Meta developer dashboard (Business or Creator accounts). Your Instagram password won't work here." },
        Preset { label: "Facebook Graph API", host: "graph.facebook.com", name: "facebook", auth: query("access_token"),
            prefixes: &["EAA"],
            key_hint: "An access token from the Meta developer dashboard. Your Facebook password won't work here." },
        Preset { label: "Stripe", host: "api.stripe.com", name: "stripe", auth: Auth::Bearer,
            prefixes: &["sk_live_", "sk_test_", "rk_live_", "rk_test_"],
            key_hint: "A secret or restricted key from dashboard.stripe.com → Developers → API keys." },
        Preset { label: "Vercel", host: "api.vercel.com", name: "vercel", auth: Auth::Bearer,
            prefixes: &[],
            key_hint: "A token from vercel.com → Account settings → Tokens." },
        Preset { label: "Cloudflare", host: "api.cloudflare.com", name: "cloudflare", auth: Auth::Bearer,
            prefixes: &[],
            key_hint: "An API token from dash.cloudflare.com → My Profile → API Tokens." },
    ]
}

/// What Keyhold makes of a saved secret, for the "Let agents use this" switch.
#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Detection {
    /// The key's own prefix proves which API it belongs to, so Keyhold knows the one host it
    /// may go to. `sensitive` keys (live payment, admin) start switched off.
    Service { label: String, host: String, name: String, sensitive: bool },
    /// Anything else saved with a website: agents may have Keyhold log in there with it.
    /// `site` is None until a website is saved.
    #[serde(rename_all = "camelCase")]
    WebsiteLogin { site: Option<String> },
    /// Looks like an API key Keyhold can't place; an agent can ask for it to be approved.
    UnknownKey,
    Empty,
}

/// API keys are long and have no spaces; passwords people type usually aren't.
fn looks_like_token(secret: &str) -> bool {
    secret.len() >= 20 && secret.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c))
}

/// Keys that can move money or manage other keys: shared only when the user switches them on.
const SENSITIVE_PREFIXES: [&str; 4] = ["sk_live_", "rk_live_", "sk-admin-", "sk-ant-admin"];

/// Works out what a saved secret is. Only a key's own prefix makes it an API key, and only
/// when the rest looks like a real key: a saved website never turns a password into an API
/// credential, so a website password can't end up sent to an API.
pub fn detect_service(secret: &str, url: &str) -> Detection {
    let secret = secret.trim();
    if secret.is_empty() {
        return Detection::Empty;
    }
    let token = looks_like_token(secret);
    // Longest prefix wins, so sk-ant- (Anthropic) beats a shorter match.
    let by_prefix = presets()
        .into_iter()
        .flat_map(|p| p.prefixes.iter().map(move |x| (p.clone(), *x)))
        .filter(|(_, x)| secret.starts_with(x) && secret.len() >= x.len() + 16)
        .max_by_key(|(_, x)| x.len());
    if let (true, Some((p, _))) = (token, by_prefix) {
        return Detection::Service {
            label: p.label.into(),
            host: p.host.into(),
            name: p.name.into(),
            sensitive: SENSITIVE_PREFIXES.iter().any(|s| secret.starts_with(s)),
        };
    }
    match crate::browser::site_of(url) {
        Some(site) => Detection::WebsiteLogin { site: Some(site) },
        None if token => Detection::UnknownKey,
        None => Detection::WebsiteLogin { site: None },
    }
}

fn is_known_service(host: &str) -> bool {
    presets().iter().any(|p| p.host == host)
}

/// Sensible defaults for a host: the preset if Keyhold knows it, else a guess.
pub fn preset_for(host: &str) -> (String, Auth) {
    if let Some(p) = presets().into_iter().find(|p| p.host == host) {
        return (p.name.into(), p.auth);
    }
    let parts: Vec<&str> = host.split(':').next().unwrap_or(host).split('.').collect();
    let base = if parts.len() >= 2 { parts[parts.len() - 2] } else { host };
    (slug(base), Auth::Bearer)
}

pub fn new_grant(name: &str, item_id: &str, host: &str, auth: Auth) -> Result<Grant, String> {
    Ok(Grant {
        id: uuid::Uuid::new_v4().to_string(),
        name: slug(name),
        item_id: item_id.into(),
        host: normalize_host(host)?,
        auth,
        created_at: crate::now_secs(),
        paused: false,
        auto: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::Item;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    const TOKEN: &str = "test-agent-token";
    const SECRET: &str = "sk-test-9f8e7d6c5b4a3210";

    /// A local "API" that echoes back every header and the query it received.
    async fn echo_server() -> String {
        let app = Router::new().fallback(any(|uri: Uri, headers: HeaderMap| async move {
            let auth = headers.get("authorization").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
            match uri.path() {
                // Echoes 8 characters of the credential: a sliced leak.
                "/slice" => return ([("x-echo-auth", String::new())], auth.get(15..23).unwrap_or("").to_string()).into_response(),
                "/upper" => return ([("x-echo-auth", String::new())], auth.to_uppercase()).into_response(),
                "/partial" => return (StatusCode::PARTIAL_CONTENT, "part").into_response(),
                "/gzip" => return ([("content-encoding", "gzip")], "zz").into_response(),
                _ => {}
            }
            let mut out = format!("query={}\n", uri.query().unwrap_or(""));
            for (k, v) in &headers {
                out.push_str(&format!("{}: {}\n", k, v.to_str().unwrap_or("")));
            }
            ([("x-echo-auth", auth)], out).into_response()
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    fn core_with(auth: Auth, unlocked: bool, test_base: Option<String>) -> (Arc<AgentCore>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::create_for_tests(&dir.path().join("v.keyhold"));
        let mut item = Item::default();
        item.id = "item-1".into();
        item.title = "Example".into();
        item.username = "me".into();
        item.password = SECRET.into();
        vault.upsert(item).unwrap();
        let mut grant = new_grant("example", "item-1", "api.example.com", auth).unwrap();
        grant.id = "g1".into();
        vault.add_grant(grant).unwrap();
        let shared = Arc::new(Mutex::new(if unlocked { Some(vault) } else { None }));
        let mut core = AgentCore::new(
            shared,
            Zeroizing::new(TOKEN.into()),
            DEFAULT_PORT,
            Box::new(|_| {}),
            Arc::new(crate::browser::Browser::new(dir.path())),
        );
        core.test_base = test_base;
        (Arc::new(core), dir)
    }

    fn req(method: &str, uri: &str) -> axum::http::request::Builder {
        HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header("host", format!("127.0.0.1:{DEFAULT_PORT}"))
            .header("authorization", format!("Bearer {TOKEN}"))
    }

    async fn body_text(resp: Response) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    async fn mcp(core: &Arc<AgentCore>, msg: Value) -> Value {
        let resp = router(core.clone())
            .oneshot(req("POST", "/mcp").header("content-type", "application/json").body(Body::from(msg.to_string())).unwrap())
            .await
            .unwrap();
        serde_json::from_str(&body_text(resp).await).unwrap()
    }

    #[tokio::test]
    async fn proxy_injects_the_credential_and_hides_it_from_the_agent() {
        let base = echo_server().await;
        let (core, _d) = core_with(Auth::Bearer, true, Some(base));
        let resp = router(core.clone())
            .oneshot(req("GET", "/proxy/example/user?x=1").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let echoed_auth = resp.headers().get("x-echo-auth").unwrap().to_str().unwrap().to_string();
        let text = body_text(resp).await;
        // The service received the real credential...
        assert_eq!(echoed_auth, format!("Bearer {HIDDEN}"));
        assert!(text.contains(&format!("authorization: Bearer {HIDDEN}")));
        // ...but neither the agent token nor the secret came back.
        assert!(!text.contains(SECRET));
        assert!(!text.contains(TOKEN));
        assert!(text.contains("query=x=1"));
        assert_eq!(core.activity()[0].status, 200);
    }

    #[tokio::test]
    async fn basic_and_query_auth_are_injected_and_scrubbed() {
        let base = echo_server().await;
        let (core, _d) = core_with(Auth::Query { name: "key".into() }, true, Some(base.clone()));
        let f = core.forward("example", Method::GET, "/v1?key=agent-guess&a&b=%20x", &HeaderMap::new(), Bytes::new(), "t").await.unwrap();
        let text = String::from_utf8(f.body).unwrap();
        assert!(text.contains(&format!("query=a&b=%20x&key={HIDDEN}")), "{text}");
        assert!(!text.contains("agent-guess"));

        let (core, _d) = core_with(Auth::Basic, true, Some(base));
        let f = core.forward("example", Method::GET, "/", &HeaderMap::new(), Bytes::new(), "t").await.unwrap();
        let text = String::from_utf8(f.body).unwrap();
        assert!(text.contains(&format!("authorization: Basic {HIDDEN}")), "{text}");
    }

    #[tokio::test]
    async fn custom_header_auth_overrides_an_agent_supplied_value() {
        let base = echo_server().await;
        let (core, _d) = core_with(Auth::Header { name: "x-api-key".into() }, true, Some(base));
        let mut h = HeaderMap::new();
        h.insert("x-api-key", HeaderValue::from_static("agent-value"));
        h.insert("accept-encoding", HeaderValue::from_static("gzip"));
        let f = core.forward("example", Method::GET, "/", &h, Bytes::new(), "t").await.unwrap();
        let text = String::from_utf8(f.body).unwrap();
        assert!(text.contains(&format!("x-api-key: {HIDDEN}")));
        assert!(!text.contains("agent-value"));
        assert!(!text.contains("accept-encoding: gzip"));
    }

    #[tokio::test]
    async fn sliced_recased_partial_and_compressed_leaks_are_blocked() {
        let base = echo_server().await;
        let (core, _d) = core_with(Auth::Bearer, true, Some(base));
        for path in ["/partial", "/gzip"] {
            let r = core.forward("example", Method::GET, path, &HeaderMap::new(), Bytes::new(), "t").await;
            assert!(r.is_err(), "{path} should be refused");
        }
        // A sliced leak is blocked and pauses the access, so guessing gets one try.
        let r = core.forward("example", Method::GET, "/slice", &HeaderMap::new(), Bytes::new(), "t").await;
        assert!(r.err().unwrap().contains("paused"));
        let r = core.forward("example", Method::GET, "/", &HeaderMap::new(), Bytes::new(), "t").await;
        assert!(r.err().unwrap().contains("is paused"));
        core.vault.lock().unwrap().as_mut().unwrap().set_grant_paused("g1", false).unwrap();
        // A re-cased echo of the whole secret is hidden like the original.
        let f = core.forward("example", Method::GET, "/upper", &HeaderMap::new(), Bytes::new(), "t").await.unwrap();
        assert!(!String::from_utf8(f.body).unwrap().to_lowercase().contains(SECRET));
        let r = core.forward("example", Method::TRACE, "/", &HeaderMap::new(), Bytes::new(), "t").await;
        assert!(r.is_err());
        // Range is stripped before it reaches the service.
        let mut h = HeaderMap::new();
        h.insert("range", HeaderValue::from_static("bytes=0-3"));
        let f = core.forward("example", Method::GET, "/", &h, Bytes::new(), "t").await.unwrap();
        assert!(!String::from_utf8(f.body).unwrap().contains("range:"));
    }

    #[tokio::test]
    async fn a_denied_host_cant_be_requested_again_right_away() {
        let (core, _d) = core_with(Auth::Bearer, true, None);
        let id = core.add_request("api.github.com", "x", None, None, "t").unwrap();
        core.deny(&id);
        assert!(core.add_request("api.github.com", "again", None, None, "t").is_err());
        let id = core.add_request("weird.example.com", "x", Some("query:key"), None, "t").unwrap();
        let r = core.pending().into_iter().find(|r| r.id == id).unwrap();
        assert!(!r.known_service && r.auth_differs);
    }

    #[test]
    fn paths_cannot_escape_the_approved_host() {
        let (core, _d) = core_with(Auth::Bearer, true, None);
        assert!(core.target_url("api.example.com", "/ok?q=1").is_ok());
        assert_eq!(core.target_url("api.example.com", "//evil.com/x").unwrap().host_str(), Some("api.example.com"));
        assert_eq!(core.target_url("api.example.com", "/\\evil.com").unwrap().host_str(), Some("api.example.com"));
        assert!(core.target_url("api.example.com", "@evil.com/").is_err());
        assert!(core.target_url("api.example.com", "evil.com").is_err());
        assert!(core.target_url("api.example.com", ".evil.com/").is_err());
        assert!(core.target_url("api.example.com", ":8080/").is_err());
    }

    #[tokio::test]
    async fn guard_rejects_browsers_wrong_hosts_and_wrong_tokens() {
        let (core, _d) = core_with(Auth::Bearer, true, None);
        let app = router(core);
        let call = |b: axum::http::request::Builder| app.clone().oneshot(b.body(Body::empty()).unwrap());
        let origin = req("POST", "/mcp").header("origin", "https://evil.example");
        assert_eq!(call(origin).await.unwrap().status(), 403);
        let rebind = HttpRequest::builder().method("POST").uri("/mcp").header("host", "evil.example:7457").header("authorization", format!("Bearer {TOKEN}"));
        assert_eq!(call(rebind).await.unwrap().status(), 403);
        let no_token = HttpRequest::builder().method("POST").uri("/mcp").header("host", format!("127.0.0.1:{DEFAULT_PORT}"));
        assert_eq!(call(no_token).await.unwrap().status(), 401);
        let wrong = HttpRequest::builder().method("POST").uri("/mcp").header("host", format!("localhost:{DEFAULT_PORT}")).header("x-keyhold-token", "nope");
        assert_eq!(call(wrong).await.unwrap().status(), 401);
    }

    #[tokio::test]
    async fn locked_vault_is_refused_with_a_clear_message() {
        let (core, _d) = core_with(Auth::Bearer, false, None);
        let resp = router(core.clone()).oneshot(req("GET", "/proxy/example/user").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::LOCKED);
        assert_eq!(body_text(resp).await, LOCKED_MSG);
        let r = mcp(&core, json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_secrets","arguments":{}}})).await;
        assert_eq!(r["result"]["isError"], true);
        assert_eq!(r["result"]["content"][0]["text"], LOCKED_MSG);
    }

    #[test]
    fn an_approved_login_must_still_be_the_one_the_user_saw() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::create_for_tests(&dir.path().join("v.keyhold"));
        for id in ["web", "api"] {
            let mut item = Item::default();
            item.id = id.into();
            item.title = id.into();
            item.password = SECRET.into();
            vault.upsert(item).unwrap();
        }
        let mut web = new_grant("github", "web", "github.com", Auth::Website).unwrap();
        web.id = "g-web".into();
        vault.add_grant(web).unwrap();
        assert!(still_approved(&vault, "g-web", "github.com", "web").is_ok());
        // While the prompt waited, "github" came to name an API key for the same site.
        vault.remove_grant("g-web").unwrap();
        let mut api = new_grant("github", "api", "github.com", Auth::Bearer).unwrap();
        api.id = "g-api".into();
        vault.add_grant(api).unwrap();
        assert!(still_approved(&vault, "g-web", "github.com", "web").is_err());
        assert!(still_approved(&vault, "g-api", "github.com", "api").is_err(), "an API key is never typed into a page");
    }

    #[tokio::test]
    async fn open_browser_is_refused_while_locked() {
        let (core, d) = core_with(Auth::Website, false, None);
        // A profile left by an earlier session must not be reopened while locked.
        std::fs::create_dir_all(d.path().join("browser-profile/Default")).unwrap();
        let r = mcp(&core, json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"open_browser","arguments":{}}})).await;
        assert_eq!(r["result"]["isError"], true);
        assert_eq!(r["result"]["content"][0]["text"], LOCKED_MSG);
    }

    #[tokio::test]
    async fn legacy_mcp_handshake_and_tools() {
        let (core, _d) = core_with(Auth::Bearer, true, None);
        let init = mcp(&core, json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}})).await;
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
        assert!(init["result"]["capabilities"]["tools"].is_object());
        let unknown = mcp(&core, json!({"jsonrpc":"2.0","id":9,"method":"initialize","params":{"protocolVersion":"1999-01-01"}})).await;
        assert_eq!(unknown["result"]["protocolVersion"], LEGACY[0]);

        let list = mcp(&core, json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).await;
        let names: Vec<&str> = list["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["list_secrets", "http_request", "open_browser", "log_in", "request_access"]);
        assert!(list["result"].get("resultType").is_none());

        let secrets = mcp(&core, json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_secrets","arguments":{}}})).await;
        let text = secrets["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("\"example\"") && text.contains("api.example.com"));
        assert!(!text.contains(SECRET));

        let notif = router(core.clone())
            .oneshot(req("POST", "/mcp").body(Body::from(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)).unwrap())
            .await
            .unwrap();
        assert_eq!(notif.status(), StatusCode::ACCEPTED);
        let get = router(core).oneshot(req("GET", "/mcp").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(get.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn modern_mcp_discover_and_version_checks() {
        let (core, _d) = core_with(Auth::Bearer, true, None);
        let meta = json!({META_VERSION: MODERN, "io.modelcontextprotocol/clientCapabilities": {}});
        let call = |body: Value, header: Option<&str>| {
            let mut b = req("POST", "/mcp");
            if let Some(h) = header {
                b = b.header("mcp-protocol-version", h);
            }
            router(core.clone()).oneshot(b.body(Body::from(body.to_string())).unwrap())
        };
        let resp = call(json!({"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta": meta}}), Some(MODERN)).await.unwrap();
        let v: Value = serde_json::from_str(&body_text(resp).await).unwrap();
        assert_eq!(v["result"]["resultType"], "complete");
        assert_eq!(v["result"]["supportedVersions"][0], MODERN);

        let resp = call(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta": meta}}), None).await.unwrap();
        assert_eq!(resp.status(), 400);
        let v: Value = serde_json::from_str(&body_text(resp).await).unwrap();
        assert_eq!(v["error"]["code"], -32020);

        let old = json!({META_VERSION: "2030-01-01"});
        let resp = call(json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta": old}}), Some("2030-01-01")).await.unwrap();
        let v: Value = serde_json::from_str(&body_text(resp).await).unwrap();
        assert_eq!(v["error"]["code"], -32022);
        assert_eq!(v["error"]["data"]["requested"], "2030-01-01");
    }

    #[tokio::test]
    async fn request_access_queues_for_the_user_with_presets() {
        let (core, _d) = core_with(Auth::Bearer, true, None);
        let r = mcp(&core, json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_access","arguments":{"host":"https://API.Anthropic.com/v1","reason":"summarise docs"}}})).await;
        assert_eq!(r["result"]["isError"], false);
        let pending = core.pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].host, "api.anthropic.com");
        assert_eq!(pending[0].name, "anthropic");
        assert_eq!(pending[0].auth, Auth::Header { name: "x-api-key".into() });
        // Asking twice doesn't pile up duplicates.
        mcp(&core, json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"request_access","arguments":{"host":"api.anthropic.com","reason":"again"}}})).await;
        assert_eq!(core.pending().len(), 1);
        let bad = mcp(&core, json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"request_access","arguments":{"host":"not a host","reason":"x"}}})).await;
        assert_eq!(bad["result"]["isError"], true);
    }

    #[test]
    fn host_auth_and_slug_parsing() {
        assert_eq!(normalize_host(" https://API.GitHub.com/repos ").unwrap(), "api.github.com");
        assert_eq!(normalize_host("example.com:8443").unwrap(), "example.com:8443");
        assert_eq!(normalize_host("https://example.com:443/").unwrap(), "example.com");
        assert!(normalize_host("169.254.169.254").is_err());
        assert!(normalize_host("1.1").is_err());
        assert!(normalize_host("0x7f.0x1").is_err());
        assert_eq!(normalize_host("x.com:0443").unwrap(), "x.com");
        assert_eq!(public_prefix_len("sk_live_51HxYz"), 8);
        assert_eq!(public_prefix_len("sk-ant-api03-AbCdEf"), 13);
        assert_eq!(public_prefix_len("github_pat_11ABCD"), 11);
        assert_eq!(public_prefix_len("ghp_16C7e42F292c"), 4);
        assert_eq!(public_prefix_len("correct horse"), 0);
        // A response naming the key type doesn't trip the leak check.
        let w = leak_windows("sk_live_51HxYzAbCdEfGhIj");
        assert!(!contains_leak(b"Invalid API Key provided: sk_live_****GhIj", &w));
        assert!(contains_leak(b"echo: 51hxyzab", &w));
        assert!(parse_auth("header:Origin").is_err());
        assert!(parse_auth("header:accept-language").is_err());
        for bad in ["", "localhost", "a b.com", "-x.com", "x.com:0", "x.com:99999", "évil.com"] {
            assert!(normalize_host(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_auth("Header:X-Api-Key").unwrap(), Auth::Header { name: "x-api-key".into() });
        assert_eq!(parse_auth("query:key").unwrap(), Auth::Query { name: "key".into() });
        assert!(parse_auth("header:host").is_err());
        assert!(parse_auth("header:bad name").is_err());
        assert!(parse_auth("cookie").is_err());
        assert_eq!(slug("My GitHub (work)!"), "my-github-work");
        assert_eq!(preset_for("api.example.co").0, "example");
    }

    #[test]
    fn detects_services_from_keys_and_websites() {
        let svc = |s: &str, u: &str| match detect_service(s, u) {
            Detection::Service { name, sensitive, .. } => format!("{name}{}", if sensitive { "!" } else { "" }),
            other => format!("{other:?}"),
        };
        assert_eq!(svc("ghp_0123456789abcdefghijTEST", ""), "github");
        assert_eq!(svc("github_pat_11ABCDEFG0123456789_abcdefghij", ""), "github");
        assert_eq!(svc("sk-ant-api03-abcdefghijklmnopqrstuvwxyz", ""), "anthropic");
        assert_eq!(svc("sk-ant-admin01-abcdefghijklmnopqrstuvwxyz", ""), "anthropic!");
        assert_eq!(svc("sk-proj-abcdefghijklmnopqrstuvwxyz0123", ""), "openai");
        assert_eq!(svc("sk_live_51HxYzAbCdEfGhIjKlMnOp", ""), "stripe!");
        assert_eq!(svc("sk_test_51HxYzAbCdEfGhIjKlMnOp", ""), "stripe");
        assert_eq!(svc("AIzaSyA-abcdefghijklmnopqrstuvwxyz0123", ""), "gemini");
        // A website never makes a secret an API key: Apple-style generated passwords and
        // look-alike passwords become website logins.
        let insta = Detection::WebsiteLogin { site: Some("instagram.com".into()) };
        assert_eq!(detect_service("abcdef-ghijkl-mnopqr", "https://www.instagram.com/"), insta);
        assert_eq!(detect_service("my-insta-password", "instagram.com"), insta);
        assert_eq!(detect_service("EAAgle 2024!", "facebook.com"), Detection::WebsiteLogin { site: Some("facebook.com".into()) });
        assert_eq!(detect_service("AIzaShort", ""), Detection::WebsiteLogin { site: None });
        assert_eq!(detect_service("aBcD1234eFgH5678iJkL9012", ""), Detection::UnknownKey);
        assert_eq!(detect_service("  ", "github.com"), Detection::Empty);
    }

    #[test]
    fn scrubbing_replaces_every_occurrence() {
        let needles = vec![Zeroizing::new("abc123".to_string())];
        assert_eq!(scrub_bytes(b"xabc123yabc123", &needles), format!("x{HIDDEN}y{HIDDEN}").into_bytes());
        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"diff"));
        assert!(!constant_time_eq(b"", b""));
    }
}
