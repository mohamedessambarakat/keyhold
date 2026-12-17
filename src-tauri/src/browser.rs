//! Keyhold's own browser for website logins.
//!
//! Keyhold starts Chrome or Edge with a separate profile and the DevTools Protocol on a
//! localhost port. The user's agent drives that browser through its own browser tool
//! (Playwright MCP attached to the same port). When the agent reaches a sign-in page it asks
//! Keyhold to log in; the user approves in Keyhold; then Keyhold fills the form in one sealed
//! step, in a script world the page can't see or tamper with, after checking the page is
//! really that site. The secrets never appear in the agent's chat or tool results.
//!
//! What this doesn't do: stop an agent that deliberately scripts the page from reading a
//! field Keyhold filled. That's why every login needs the user's approval.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ws::{Message as AxMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

/// Dev builds use their own port so they can run beside the installed app.
pub const PORT: u16 = if cfg!(debug_assertions) { 9245 } else { 9244 };

pub fn cdp_endpoint() -> String {
    format!("http://127.0.0.1:{PORT}")
}

/// Chrome listens on a random port only Keyhold learns (from the profile's
/// DevToolsActivePort file). Agents reach it through Keyhold's own gateway on the fixed
/// PORT: if another program already holds that port, binding fails and Keyhold refuses,
/// rather than typing passwords into whatever answers there.
pub struct Browser {
    profile_dir: PathBuf,
    chrome: Chrome,
    gateway: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    /// Two open_browser calls at once must not start two browsers.
    starting: tokio::sync::Mutex<()>,
}

/// The browser Keyhold started and its DevTools port, shared with the gateway.
#[derive(Clone, Default)]
struct Chrome {
    port: Arc<Mutex<Option<u16>>>,
    child: Arc<Mutex<Option<Child>>>,
}

impl Chrome {
    /// Chrome's DevTools port, only while the browser Keyhold started is still running:
    /// once it exits, any program could be listening on that port.
    fn live_port(&self) -> Option<u16> {
        let running = self.child.lock().unwrap().as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None)));
        let mut port = self.port.lock().unwrap();
        if !running {
            *port = None;
        }
        *port
    }
}

/// A tab showing a login's site, found before asking the user.
pub struct LoginTab {
    pub url: String,
    ws: String,
}

/// What to type in, for one login. Wiped when dropped.
pub struct Credentials {
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub totp_code: Option<Zeroizing<String>>,
    /// A password was filled on this site moments ago, so a plainly labelled code field on
    /// the next screen is the 2FA step rather than some other "code".
    pub expecting_code: bool,
}

pub enum Filled {
    Password,
    UsernameOnly,
    Code,
}

impl Browser {
    pub fn new(data_dir: &Path) -> Browser {
        let profile_dir = data_dir.join("browser-profile");
        // A session left behind by a crash (release builds abort on panic) goes at start.
        let _ = wipe_profile(&profile_dir);
        Browser {
            profile_dir,
            chrome: Chrome::default(),
            gateway: Mutex::new(None),
            starting: tokio::sync::Mutex::new(()),
        }
    }

    fn live_chrome_port(&self) -> Option<u16> {
        self.chrome.live_port()
    }

    fn chrome_base(&self) -> Option<String> {
        self.live_chrome_port().map(|p| format!("http://127.0.0.1:{p}"))
    }

    async fn chrome_alive(&self) -> bool {
        match self.chrome_base() {
            Some(base) => get_json(&format!("{base}/json/version")).await.is_ok(),
            None => false,
        }
    }

    /// Starts Keyhold's browser and its gateway unless they're already running.
    pub async fn ensure_running(&self) -> Result<(), String> {
        let _one_at_a_time = self.starting.lock().await;
        self.ensure_gateway().await?;
        if self.chrome_alive().await {
            return Ok(());
        }
        // A Keyhold browser left running by a crash still holds this profile; Chrome would
        // hand any new launch over to it. Close it first.
        let port_file = self.profile_dir.join("DevToolsActivePort");
        close_via_port_file(&port_file);
        self.close();
        let exe = find_browser().ok_or("Keyhold needs Google Chrome or Microsoft Edge for website logins. Install one of them.")?;
        // Every start gets an empty profile, so no logged-in session survives a lock or a
        // crash. A browser that just quit may still hold its files for a moment.
        let mut wiped = wipe_profile(&self.profile_dir);
        for _ in 0..20 {
            if wiped.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            wiped = wipe_profile(&self.profile_dir);
        }
        wiped.map_err(|_| "Keyhold's previous browser is still closing. Try again in a moment.".to_string())?;
        let child = Command::new(&exe)
            .arg("--remote-debugging-port=0")
            .arg(format!("--user-data-dir={}", self.profile_dir.display()))
            .args(["--no-first-run", "--no-default-browser-check", "about:blank"])
            .spawn()
            .map_err(|e| format!("Couldn't start {}: {e}", exe.display()))?;
        *self.chrome.child.lock().unwrap() = Some(child);
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let port = std::fs::read_to_string(&port_file)
                .ok()
                .and_then(|t| t.lines().next().and_then(|l| l.trim().parse::<u16>().ok()));
            if let Some(port) = port {
                *self.chrome.port.lock().unwrap() = Some(port);
                if self.chrome_alive().await {
                    return Ok(());
                }
            }
        }
        Err("Keyhold's browser didn't start in time.".into())
    }

    /// Binds Keyhold's gateway on PORT. Failing to bind means another program holds it.
    async fn ensure_gateway(&self) -> Result<(), String> {
        if self.gateway.lock().unwrap().is_some() {
            return Ok(());
        }
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", PORT)).await.map_err(|_| {
            format!("Another program is using port {PORT}, so Keyhold can't open its browser safely. Close that program and try again.")
        })?;
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let app = gateway_router(self.chrome.clone());
        tauri::async_runtime::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });
        *self.gateway.lock().unwrap() = Some(tx);
        Ok(())
    }

    /// Closes the browser Keyhold started (on lock, when agent access is turned off, and
    /// before an update restarts Keyhold), ending its logged-in sessions' exposure.
    pub fn close(&self) {
        *self.chrome.port.lock().unwrap() = None;
        close_via_port_file(&self.profile_dir.join("DevToolsActivePort"));
        if let Some(mut c) = self.chrome.child.lock().unwrap().take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        // Chrome's helper processes can hold the cookie files a moment after the main one
        // exits. Failing that, the next start (or Keyhold's next launch) wipes it for certain.
        for _ in 0..10 {
            if wipe_profile(&self.profile_dir).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The one tab showing `site`. Refuses when there are none or several, so Keyhold never
    /// guesses which page the user is approving.
    pub async fn find_login_tab(&self, site: &str) -> Result<LoginTab, String> {
        let (base, port) = match (self.chrome_alive().await, self.live_chrome_port()) {
            (true, Some(p)) => (format!("http://127.0.0.1:{p}"), p),
            _ => return Err("Keyhold's browser isn't open. Call open_browser first.".into()),
        };
        let targets: Vec<Value> = serde_json::from_value(get_json(&format!("{base}/json/list")).await?).map_err(|e| e.to_string())?;
        let matching: Vec<LoginTab> = targets
            .iter()
            .filter(|t| t["type"] == "page")
            .filter_map(|t| {
                let url = t["url"].as_str()?;
                let host = fillable_host(url)?;
                let ws = t["webSocketDebuggerUrl"].as_str()?.to_string();
                // Keyhold types passwords into this socket: it must be a page of its own browser.
                (own_page_socket(&ws, port) && site_matches(&host, site)).then(|| LoginTab { url: url.to_string(), ws })
            })
            .collect();
        match matching.len() {
            0 => Err(format!("No tab in Keyhold's browser is showing {site} over https. Open its sign-in page there first.")),
            1 => Ok(matching.into_iter().next().expect("one")),
            _ => Err(format!("More than one tab is showing {site}. Close the others so Keyhold knows which page to log in on.")),
        }
    }

    /// Fills the sign-in form on `tab` in one sealed step and submits it.
    pub async fn fill(&self, tab: &LoginTab, creds: &Credentials) -> Result<Filled, String> {
        let mut page = Page::connect(&tab.ws).await?;
        let world = page.isolated_world().await?;
        let code = creds.totp_code.as_ref().map(|c| c.as_str());
        let result = page
            .call(
                "Runtime.callFunctionOn",
                json!({
                    "functionDeclaration": FILL,
                    "executionContextId": world,
                    // The secrets travel as call arguments into the sealed world; they are
                    // never part of any script source and never returned.
                    "arguments": [
                        {"value": tab.url},
                        {"value": creds.username.as_str()},
                        {"value": creds.password.as_str()},
                        {"value": code},
                        {"value": creds.expecting_code},
                    ],
                    "returnByValue": true,
                }),
            )
            .await?;
        let v = &result["result"]["value"];
        if let Some(err) = v["error"].as_str() {
            return Err(err.to_string());
        }
        if v["pressEnter"] == true {
            page.press_enter().await?;
        }
        match v["filled"].as_str() {
            Some("password") => Ok(Filled::Password),
            Some("username") => Ok(Filled::UsernameOnly),
            Some("code") => Ok(Filled::Code),
            _ => Err("Keyhold couldn't fill this page.".into()),
        }
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        self.close();
        if let Some(tx) = self.gateway.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }
}

/// Asks the browser recorded in the profile's port file to quit (Browser.close over its
/// DevTools socket). Works for a browser started by an earlier Keyhold run too.
fn close_via_port_file(port_file: &Path) {
    let Ok(text) = std::fs::read_to_string(port_file) else { return };
    let mut lines = text.lines();
    let (Some(port), Some(path)) = (lines.next(), lines.next()) else { return };
    // This runs while locking, so whatever holds the port gets a few seconds at most.
    if let Ok(port) = port.trim().parse::<u16>() {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        if let Ok(stream) = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let url = format!("ws://127.0.0.1:{port}{}", path.trim());
            if let Ok((mut ws, _)) = tokio_tungstenite::tungstenite::client(url, stream) {
                let _ = ws.send(Message::text(json!({"id": 1, "method": "Browser.close"}).to_string()));
                let _ = ws.read();
            }
        }
    }
    let _ = std::fs::remove_file(port_file);
}

/// True for a DevTools page socket on Keyhold's own browser: ws://127.0.0.1:<port>/devtools/page/...
fn own_page_socket(ws: &str, port: u16) -> bool {
    let Ok(u) = url::Url::parse(ws) else { return false };
    u.scheme() == "ws"
        && u.username().is_empty()
        && u.password().is_none()
        && u.host_str() == Some("127.0.0.1")
        && u.port() == Some(port)
        && u.path().starts_with("/devtools/page/")
}

/// Deletes the browser profile: cookies, storage and the rest of any logged-in session.
fn wipe_profile(dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

async fn get_json(url: &str) -> Result<Value, String> {
    let resp = reqwest::Client::new().get(url).timeout(Duration::from_secs(3)).send().await.map_err(|e| e.to_string())?;
    resp.json::<Value>().await.map_err(|e| e.to_string())
}

// ---------- gateway: the fixed port agents' browser tools attach to ----------

fn gateway_router(chrome: Chrome) -> Router {
    Router::new()
        .route("/json", get(json_proxy))
        .route("/json/{*rest}", get(json_proxy))
        .route("/devtools/{*rest}", get(ws_proxy))
        .layer(axum::middleware::from_fn(gateway_guard))
        .with_state(chrome)
}

/// Same rules as the agent server: local, non-browser callers only.
async fn gateway_guard(req: Request, next: axum::middleware::Next) -> Response {
    let headers = req.headers();
    let host = headers.get("host").and_then(|h| h.to_str().ok()).unwrap_or("");
    if headers.contains_key("origin") || (host != format!("127.0.0.1:{PORT}") && host != format!("localhost:{PORT}")) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

/// Relays Chrome's discovery endpoints, pointing every WebSocket address at the gateway.
async fn json_proxy(State(chrome): State<Chrome>, uri: Uri) -> Response {
    let Some(port) = chrome.live_port() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "Keyhold's browser isn't open. Ask Keyhold to open_browser first.").into_response();
    };
    let url = format!("http://127.0.0.1:{port}{}", uri.path_and_query().map(|p| p.as_str()).unwrap_or("/json"));
    let Ok(resp) = reqwest::Client::new().get(url).timeout(Duration::from_secs(5)).send().await else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    let Ok(body) = resp.text().await else { return StatusCode::BAD_GATEWAY.into_response() };
    let body = body
        .replace(&format!("127.0.0.1:{port}"), &format!("127.0.0.1:{PORT}"))
        .replace(&format!("localhost:{port}"), &format!("127.0.0.1:{PORT}"));
    ([("content-type", "application/json")], body).into_response()
}

/// Pipes one DevTools WebSocket between the agent's browser tool and Chrome.
async fn ws_proxy(State(chrome): State<Chrome>, uri: Uri, _headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    let Some(port) = chrome.live_port() else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
    let target = format!("ws://127.0.0.1:{port}{}", uri.path());
    ws.max_message_size(MAX_CDP_MESSAGE).max_frame_size(MAX_CDP_MESSAGE).on_upgrade(move |client| bridge(client, target))
}

/// Full-page screenshots and big DOM snapshots are large; don't cut the agent's session off.
const MAX_CDP_MESSAGE: usize = 512 << 20;

async fn bridge(client: WebSocket, target: String) {
    let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_CDP_MESSAGE))
        .max_frame_size(Some(MAX_CDP_MESSAGE));
    let Ok((upstream, _)) = tokio_tungstenite::connect_async_with_config(&target, Some(config), false).await else { return };
    let (mut up_tx, mut up_rx) = upstream.split();
    let (mut cl_tx, mut cl_rx) = client.split();
    let to_chrome = async {
        while let Some(Ok(m)) = cl_rx.next().await {
            let m = match m {
                AxMessage::Text(t) => Message::text(t.as_str()),
                AxMessage::Binary(b) => Message::binary(b),
                AxMessage::Close(_) => break,
                _ => continue,
            };
            if up_tx.send(m).await.is_err() {
                break;
            }
        }
    };
    let to_client = async {
        while let Some(Ok(m)) = up_rx.next().await {
            let m = match m {
                Message::Text(t) => AxMessage::Text(t.as_str().into()),
                Message::Binary(b) => AxMessage::Binary(b),
                Message::Close(_) => break,
                _ => continue,
            };
            if cl_tx.send(m).await.is_err() {
                break;
            }
        }
    };
    tokio::select! { _ = to_chrome => {}, _ = to_client => {} }
}

fn is_loopback(host: &str) -> bool {
    host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The host of a page Keyhold may type a password into: https only (plain http only on this
/// computer itself), never file:, data: or browser pages.
fn fillable_host(url: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    let host = u.host_str()?.trim_matches(['[', ']']).to_ascii_lowercase();
    match u.scheme() {
        "https" => Some(host),
        "http" if is_loopback(&host) => Some(host),
        _ => None,
    }
}

/// The owner's domain, by the Public Suffix List including its private section: for
/// `www.instagram.com` it's `instagram.com`, but for `evil.wordpress.com` or
/// `someone.github.io` it's the whole name, because those belong to someone else.
fn registrable(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok() || host == "localhost" {
        return Some(host);
    }
    psl::domain_str(&host).map(str::to_string)
}

/// Whether a page on `host` belongs to the same owner as the login's `site`.
pub fn site_matches(host: &str, site: &str) -> bool {
    match (registrable(host), registrable(site)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// The website a login belongs to, from its saved URL: `https://www.instagram.com/x` gives
/// `instagram.com`.
pub fn site_of(url: &str) -> Option<String> {
    let raw = url.trim();
    if raw.is_empty() {
        return None;
    }
    let with_scheme = if raw.contains("://") { raw.to_string() } else { format!("https://{raw}") };
    let host = url::Url::parse(&with_scheme).ok()?.host_str()?.trim_matches(['[', ']']).to_ascii_lowercase();
    let host = host.trim_start_matches("www.").to_string();
    (host.contains('.') || is_loopback(&host)).then_some(host)
}

/// A short name for a site's login: `instagram` for instagram.com, `example` for
/// example.co.uk; addresses keep their full form.
pub fn login_name(site: &str) -> String {
    match registrable(site) {
        Some(d) if d.parse::<std::net::IpAddr>().is_err() && d != "localhost" => d.split('.').next().unwrap_or(&d).to_string(),
        _ => site.to_string(),
    }
}

fn find_browser() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if cfg!(windows) {
        for var in ["LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)"] {
            if let Some(base) = std::env::var_os(var) {
                let base = PathBuf::from(base);
                candidates.push(base.join(r"Google\Chrome\Application\chrome.exe"));
                candidates.push(base.join(r"Microsoft\Edge\Application\msedge.exe"));
            }
        }
    } else if cfg!(target_os = "macos") {
        candidates.push("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into());
        candidates.push("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge".into());
    }
    candidates.into_iter().find(|p| p.exists())
}

/// The whole fill, run in Keyhold's isolated world on the page's main frame. It checks the
/// page is still on the approved host and is a plain sign-in form, sets values with the
/// browser's own setters (which page scripts can't intercept from there), fires the input
/// events frameworks listen for, and submits. One call: if the page navigates, this world is
/// destroyed and the fill fails instead of typing into the new page.
const FILL: &str = r#"function (approvedUrl, username, password, code, expectingCode) {
  const proto = HTMLInputElement.prototype;
  const setValue = Object.getOwnPropertyDescriptor(proto, 'value').set;
  // Only the exact page the user approved: same origin (scheme, host, port) and path.
  const approved = new URL(approvedUrl);
  if (location.origin !== approved.origin || location.pathname !== approved.pathname) {
    return { error: 'The tab moved to ' + location.origin + location.pathname + ' after you approved ' + approved.origin + approved.pathname + '. Nothing was typed.' };
  }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
  if (location.protocol !== 'https:' && !loopback) {
    return { error: 'Keyhold only fills passwords over https. Nothing was typed.' };
  }
  const visible = (e) => {
    const r = e.getBoundingClientRect(), s = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && !e.disabled && !e.readOnly;
  };
  const label = (e) => [e.name, e.id, e.getAttribute('aria-label'), e.placeholder].join(' ');
  const inputs = [...document.querySelectorAll('input')].filter(visible);
  const passwords = inputs.filter((i) => i.type === 'password');
  if (passwords.length > 1 || passwords.some((p) => p.autocomplete === 'new-password')) {
    return { error: 'This looks like a change-password or sign-up page, not a sign-in page. Keyhold only fills sign-in forms.' };
  }
  const fill = (el, value) => {
    el.focus();
    setValue.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  // Submit the way a person would: click the form's sign-in button (sites often log in from
  // its click handler), else press Enter.
  const submit = (el) => {
    const f = el.form;
    const btn = f && [...f.querySelectorAll('button, input[type=submit], input[type=image]')]
      .find((b) => visible(b) && (b.type === 'submit' || b.type === 'image' || (b.tagName === 'BUTTON' && !b.getAttribute('type'))));
    if (btn) { btn.click(); return false; }
    return true;
  };
  // A plain GET form would put the password into the page address, where the agent can read it.
  if (passwords[0] && passwords[0].form && passwords[0].form.getAttribute('method')?.toLowerCase() === 'get' && passwords[0].form.getAttribute('action')) {
    return { error: 'This form would send the password in the page address. Keyhold refuses to fill it.' };
  }
  const pass = passwords[0];
  const texty = inputs.filter((i) => ['text', 'email', 'tel', ''].includes(i.type));
  if (pass) {
    let user = texty.find((i) => i.autocomplete === 'username' || /user|email|login|phone|account/i.test(label(i)));
    if (!user) user = texty.filter((i) => i.compareDocumentPosition(pass) & Node.DOCUMENT_POSITION_FOLLOWING).pop();
    if (user && username) fill(user, username);
    fill(pass, password);
    return { filled: 'password', pressEnter: submit(pass) };
  }
  // A 2FA code goes only into a field that says it's a one-time code, or a plainly labelled
  // code field right after a password step: never a "security code" on a payment form.
  const otp = inputs.find((i) => i.autocomplete === 'one-time-code') ||
    (expectingCode && inputs.find((i) => i.type !== 'password' && /otp|2fa|totp|verification|one.?time|auth.?code/i.test(label(i))));
  if (otp) {
    if (!code) return { error: 'The page asks for a 2FA code, but this login has no 2FA key saved in Keyhold.' };
    fill(otp, code);
    return { filled: 'code', pressEnter: submit(otp) };
  }
  const user = texty.find((i) => i.autocomplete === 'username' || /user|email|login|phone|account/i.test(label(i))) ||
    (texty.length === 1 ? texty[0] : undefined);
  if (user && username) {
    fill(user, username);
    return { filled: 'username', pressEnter: submit(user) };
  }
  return { error: "Keyhold couldn't find a sign-in form on this page. Open the site's sign-in page first." };
}"#;

/// One DevTools connection to a page tab.
struct Page {
    ws: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    next_id: u64,
}

impl Page {
    async fn connect(ws_url: &str) -> Result<Page, String> {
        let (ws, _) = tokio_tungstenite::connect_async(ws_url).await.map_err(|e| format!("Couldn't reach the browser tab: {e}"))?;
        Ok(Page { ws, next_id: 1 })
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let msg = Zeroizing::new(json!({"id": id, "method": method, "params": params}).to_string());
        self.ws.send(Message::text(msg.as_str())).await.map_err(|e| e.to_string())?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let next = tokio::time::timeout_at(deadline, self.ws.next())
                .await
                .map_err(|_| "The browser tab stopped responding.".to_string())?;
            let text = match next {
                Some(Ok(Message::Text(text))) => text,
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(format!("The browser tab connection failed: {e}")),
                None => return Err("The browser tab closed.".into()),
            };
            let v: Value = serde_json::from_str(text.as_str()).unwrap_or(Value::Null);
            if v["id"].as_u64() == Some(id) {
                if let Some(err) = v.get("error") {
                    return Err(format!("Browser error: {}", err["message"].as_str().unwrap_or("unknown")));
                }
                if v["result"].get("exceptionDetails").is_some() {
                    return Err("Keyhold's fill script failed on this page.".into());
                }
                return Ok(v["result"].clone());
            }
        }
    }

    /// A script world on the main frame that page scripts can't see into.
    async fn isolated_world(&mut self) -> Result<u64, String> {
        let tree = self.call("Page.getFrameTree", json!({})).await?;
        let frame = tree["frameTree"]["frame"]["id"].as_str().ok_or("No page frame.")?.to_string();
        let world = self
            .call("Page.createIsolatedWorld", json!({"frameId": frame, "worldName": "keyhold", "grantUniveralAccess": false}))
            .await?;
        world["executionContextId"].as_u64().ok_or_else(|| "Couldn't open a script world on the page.".into())
    }

    /// For sign-in pages without a form element: Enter on the field the fill focused.
    async fn press_enter(&mut self) -> Result<(), String> {
        for kind in ["rawKeyDown", "char", "keyUp"] {
            let mut p = json!({"type": kind, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13});
            if kind == "char" {
                p["text"] = json!("\r");
            }
            self.call("Input.dispatchKeyEvent", p).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in that answers like Chrome's DevTools endpoint, with one sign-in tab.
    async fn fake_devtools(ws_url: String) -> u16 {
        let version = json!({"Browser": "Fake", "webSocketDebuggerUrl": "ws://127.0.0.1:1/devtools/browser/fake"});
        let list = json!([{"type": "page", "url": "https://github.com/login", "webSocketDebuggerUrl": ws_url}]);
        let app = Router::new()
            .route("/json/version", get(move || async move { axum::Json(version) }))
            .route("/json/list", get(move || async move { axum::Json(list) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        port
    }

    fn exited_child() -> Child {
        let mut c = if cfg!(windows) { Command::new("cmd").args(["/C", "exit"]).spawn() } else { Command::new("true").spawn() }.unwrap();
        c.wait().unwrap();
        c
    }

    #[tokio::test]
    async fn a_program_on_a_dead_browsers_port_is_not_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let browser = Browser::new(dir.path());
        // Keyhold's Chrome has exited; another program now answers on its old port.
        let port = fake_devtools("ws://127.0.0.1:9/devtools/page/x".into()).await;
        *browser.chrome.port.lock().unwrap() = Some(port);
        *browser.chrome.child.lock().unwrap() = Some(exited_child());
        let err = browser.find_login_tab("github.com").await.err().expect("must refuse");
        assert!(err.contains("isn't open"), "{err}");
        assert!(browser.chrome.port.lock().unwrap().is_none(), "the stale port is forgotten");
    }

    #[tokio::test]
    async fn the_gateway_refuses_a_dead_browsers_port() {
        use tower::ServiceExt;
        let port = fake_devtools("ws://127.0.0.1:9/devtools/page/x".into()).await;
        let chrome = Chrome::default();
        *chrome.port.lock().unwrap() = Some(port);
        *chrome.child.lock().unwrap() = Some(exited_child());
        let req = axum::http::Request::get("/json/list")
            .header("host", format!("127.0.0.1:{PORT}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = gateway_router(chrome).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn only_page_sockets_on_keyholds_own_browser_are_accepted() {
        assert!(own_page_socket("ws://127.0.0.1:5000/devtools/page/ABC", 5000));
        assert!(!own_page_socket("ws://127.0.0.1:5001/devtools/page/ABC", 5000));
        assert!(!own_page_socket("ws://evil.example:5000/devtools/page/ABC", 5000));
        assert!(!own_page_socket("ws://127.0.0.1:5000/devtools/browser/ABC", 5000));
        assert!(!own_page_socket("ws://127.0.0.1:5000@evil.example/devtools/page/ABC", 5000));
    }

    #[test]
    fn closing_never_hangs_on_a_silent_port() {
        // Something holds the old port, accepts connections and never answers.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for s in listener.incoming() {
                held.push(s);
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let port_file = dir.path().join("DevToolsActivePort");
        std::fs::write(&port_file, format!("{port}\n/devtools/browser/x\n")).unwrap();
        let start = std::time::Instant::now();
        close_via_port_file(&port_file);
        assert!(start.elapsed() < Duration::from_secs(5), "took {:?}", start.elapsed());
        assert!(!port_file.exists());
    }

    #[test]
    fn a_profile_left_by_a_crash_is_wiped_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let cookies = dir.path().join("browser-profile/Default/Network/Cookies");
        std::fs::create_dir_all(cookies.parent().unwrap()).unwrap();
        std::fs::write(&cookies, "session=abc").unwrap();
        let _browser = Browser::new(dir.path());
        assert!(!dir.path().join("browser-profile").exists());
    }

    #[test]
    fn closing_wipes_the_logged_in_profile() {
        let dir = tempfile::tempdir().unwrap();
        let cookies = dir.path().join("browser-profile/Default/Network/Cookies");
        std::fs::create_dir_all(cookies.parent().unwrap()).unwrap();
        std::fs::write(&cookies, "session=abc").unwrap();
        let browser = Browser::new(dir.path());
        std::fs::create_dir_all(cookies.parent().unwrap()).unwrap();
        std::fs::write(&cookies, "session=abc").unwrap();
        browser.close();
        assert!(!dir.path().join("browser-profile").exists());
        // No profile at all is fine too.
        assert!(wipe_profile(&dir.path().join("browser-profile")).is_ok());
    }

    #[test]
    fn site_matching_follows_domain_ownership() {
        assert_eq!(site_of("https://www.instagram.com/accounts/login").as_deref(), Some("instagram.com"));
        assert_eq!(site_of("github.com").as_deref(), Some("github.com"));
        assert_eq!(site_of(""), None);
        assert!(site_matches("www.instagram.com", "instagram.com"));
        assert!(site_matches("m.instagram.com", "instagram.com"));
        assert!(site_matches("accounts.google.com", "google.com"));
        assert!(!site_matches("notinstagram.com", "instagram.com"));
        assert!(!site_matches("instagram.com.evil.io", "instagram.com"));
        // Subdomains that belong to other people never match the parent's login.
        assert!(!site_matches("evil.github.io", "github.io"));
        assert!(!site_matches("someone.blogspot.com", "blogspot.com"));
        assert!(site_matches("www.example.co.uk", "example.co.uk"));
        assert!(site_matches("127.0.0.1", "127.0.0.1"));
        assert!(!site_matches("localhost", "127.0.0.1"));
    }

    #[test]
    fn only_https_pages_are_fillable() {
        assert_eq!(fillable_host("https://WWW.Instagram.com/").as_deref(), Some("www.instagram.com"));
        assert_eq!(fillable_host("http://www.instagram.com/"), None);
        assert_eq!(fillable_host("http://127.0.0.1:8765/").as_deref(), Some("127.0.0.1"));
        assert_eq!(fillable_host("file:///C:/login.html"), None);
        assert_eq!(fillable_host("chrome://settings"), None);
    }

    #[test]
    fn login_names_come_from_the_owner_domain() {
        assert_eq!(login_name("instagram.com"), "instagram");
        assert_eq!(login_name("example.co.uk"), "example");
        assert_eq!(login_name("127.0.0.1"), "127.0.0.1");
    }
}
