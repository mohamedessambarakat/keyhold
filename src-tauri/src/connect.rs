//! One-click hookup of Keyhold's MCP server into the AI agents installed on this machine.
//! Each agent keeps MCP servers in its own config; Keyhold adds or removes one entry named
//! `keyhold` and leaves everything else in those files untouched.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;
use serde_json::{json, Value};

/// Dev builds register under their own name so testing never rewrites the entry the
/// installed app's agents rely on.
const ENTRY: &str = if cfg!(debug_assertions) { "keyhold-dev" } else { "keyhold" };

/// The agent's browser tool, attached to Keyhold's browser for website logins.
const BROWSER_ENTRY: &str = if cfg!(debug_assertions) { "keyhold-browser-dev" } else { "keyhold-browser" };
/// Pinned so a new upstream release can't change what runs on the user's machine unseen.
const PLAYWRIGHT_MCP: &str = "@playwright/mcp@0.0.87";

/// How to start Playwright MCP attached to Keyhold's browser. npx is a .cmd shim on
/// Windows, which only cmd can launch.
fn browser_command() -> (String, Vec<String>) {
    let mut args = vec!["-y".to_string(), PLAYWRIGHT_MCP.to_string(), "--cdp-endpoint".to_string(), crate::browser::cdp_endpoint()];
    if cfg!(windows) {
        let mut a = vec!["/c".to_string(), "npx".to_string()];
        a.append(&mut args);
        ("cmd".into(), a)
    } else {
        ("npx".into(), args)
    }
}

const SANDBOX_MSG: &str =
    "Dev builds don't change your real Claude Code config. Set KEYHOLD_DEV_REAL_AGENTS=1 to allow it.";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub installed: bool,
    pub connected: bool,
}

pub struct Paths {
    pub home: PathBuf,
    /// Dev builds edit a sandbox instead of the user's real agent configs, unless the
    /// developer opts in with KEYHOLD_DEV_REAL_AGENTS=1.
    pub sandboxed: bool,
}

impl Paths {
    pub fn new(real_home: PathBuf, dev_data_dir: PathBuf) -> Paths {
        let real = !cfg!(debug_assertions) || std::env::var("KEYHOLD_DEV_REAL_AGENTS").is_ok_and(|v| v == "1");
        if real {
            Paths { home: real_home, sandboxed: false }
        } else {
            Paths { home: dev_data_dir.join("agent-home"), sandboxed: true }
        }
    }
}

impl Paths {
    fn claude_json(&self) -> PathBuf {
        self.home.join(".claude.json")
    }
    fn codex_dir(&self) -> PathBuf {
        let env = if self.sandboxed { None } else { std::env::var_os("CODEX_HOME") };
        env.map(PathBuf::from).unwrap_or_else(|| self.home.join(".codex"))
    }
    fn codex_toml(&self) -> PathBuf {
        self.codex_dir().join("config.toml")
    }
    fn cursor_json(&self) -> PathBuf {
        self.home.join(".cursor").join("mcp.json")
    }
}

pub fn list(p: &Paths) -> Vec<AgentInfo> {
    vec![
        AgentInfo {
            id: "claude-code",
            name: "Claude Code",
            installed: p.claude_json().exists() || (!p.sandboxed && claude_command().is_some()),
            connected: json_has_entry(&p.claude_json(), &["mcpServers"]),
        },
        AgentInfo {
            id: "codex",
            name: "Codex",
            installed: p.codex_dir().exists(),
            connected: toml_has_entry(&p.codex_toml()),
        },
        AgentInfo {
            id: "cursor",
            name: "Cursor",
            installed: p.home.join(".cursor").exists(),
            connected: json_has_entry(&p.cursor_json(), &["mcpServers"]),
        },
    ]
}

pub fn connect(p: &Paths, id: &str, url: &str, token: &str) -> Result<(), String> {
    match id {
        "claude-code" if p.sandboxed => Err(SANDBOX_MSG.into()),
        "claude-code" => {
            // Claude Code rewrites ~/.claude.json constantly; its own CLI is the safe writer.
            let _ = run_claude(&["mcp", "remove", ENTRY, "--scope", "user"]);
            let _ = run_claude(&["mcp", "remove", BROWSER_ENTRY, "--scope", "user"]);
            let auth = format!("Authorization: Bearer {token}");
            let who = "X-Keyhold-Agent: Claude Code";
            run_claude(&["mcp", "add", "--transport", "http", "--scope", "user", ENTRY, url, "--header", &auth, "--header", who])?;
            let (cmd, args) = browser_command();
            let mut add = vec!["mcp", "add", "--scope", "user", BROWSER_ENTRY, "--", cmd.as_str()];
            add.extend(args.iter().map(String::as_str));
            run_claude(&add)
        }
        "codex" => edit_codex(&p.codex_toml(), Some((url, token))),
        "cursor" => edit_json(&p.cursor_json(), Some((url, token, "Cursor"))),
        _ => Err("Unknown agent.".into()),
    }
}

pub fn disconnect(p: &Paths, id: &str) -> Result<(), String> {
    match id {
        "claude-code" if p.sandboxed => Err(SANDBOX_MSG.into()),
        "claude-code" => {
            let _ = run_claude(&["mcp", "remove", BROWSER_ENTRY, "--scope", "user"]);
            run_claude(&["mcp", "remove", ENTRY, "--scope", "user"])
        }
        "codex" => edit_codex(&p.codex_toml(), None),
        "cursor" => edit_json(&p.cursor_json(), None),
        _ => Err("Unknown agent.".into()),
    }
}

/// The config any other MCP-capable agent needs, for copy and paste.
pub fn snippet(url: &str, token: &str) -> String {
    let (cmd, args) = browser_command();
    serde_json::to_string_pretty(&json!({
        "mcpServers": {
            ENTRY: {"type": "http", "url": url, "headers": {
                "Authorization": format!("Bearer {token}"),
                "X-Keyhold-Agent": "Other agent",
            }},
            BROWSER_ENTRY: {"command": cmd, "args": args},
        }
    }))
    .unwrap_or_default()
}

// ---------- Claude Code ----------

fn claude_command() -> Option<Vec<String>> {
    let probe = |cmd: &[&str]| {
        let mut c = Command::new(cmd[0]);
        c.args(&cmd[1..]).arg("--version");
        hide_window(&mut c);
        c.output().is_ok_and(|o| o.status.success())
    };
    if probe(&["claude"]) {
        return Some(vec!["claude".into()]);
    }
    // npm installs a claude.cmd shim on Windows, which only cmd can run.
    if cfg!(windows) && probe(&["cmd", "/C", "claude"]) {
        return Some(vec!["cmd".into(), "/C".into(), "claude".into()]);
    }
    None
}

fn run_claude(args: &[&str]) -> Result<(), String> {
    let base = claude_command().ok_or("Couldn't find the claude command. Is Claude Code installed?")?;
    let mut c = Command::new(&base[0]);
    c.args(&base[1..]).args(args);
    hide_window(&mut c);
    let out = c.output().map_err(|e| format!("Couldn't run claude: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if msg.is_empty() { "claude mcp failed.".into() } else { msg })
    }
}

#[cfg(windows)]
fn hide_window(c: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    c.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_window(_: &mut Command) {}

// ---------- JSON configs (Cursor, and reading Claude Code's) ----------

fn json_has_entry(path: &Path, parents: &[&str]) -> bool {
    let Ok(text) = fs::read_to_string(path) else { return false };
    let Ok(v) = serde_json::from_str::<Value>(&text) else { return false };
    // Walk with get(), never indexing: a file that is valid JSON but not an object must
    // not crash the app.
    let mut cur = &v;
    for p in parents {
        let Some(next) = cur.get(*p) else { return false };
        cur = next;
    }
    cur.get(ENTRY).is_some()
}

fn edit_json(path: &Path, entry: Option<(&str, &str, &str)>) -> Result<(), String> {
    let mut root: Value = match fs::read_to_string(path) {
        Ok(text) if !text.trim().is_empty() => serde_json::from_str(&text)
            .map_err(|e| format!("{} isn't valid JSON ({e}); fix it first.", path.display()))?,
        _ => json!({}),
    };
    if !root.is_object() {
        return Err(format!("{} has an unexpected shape.", path.display()));
    }
    if !root["mcpServers"].is_object() {
        root["mcpServers"] = json!({});
    }
    let servers = root["mcpServers"].as_object_mut().expect("just made an object");
    match entry {
        Some((url, token, who)) => {
            servers.insert(
                ENTRY.into(),
                json!({"url": url, "headers": {"Authorization": format!("Bearer {token}"), "X-Keyhold-Agent": who}}),
            );
            let (cmd, args) = browser_command();
            servers.insert(BROWSER_ENTRY.into(), json!({"command": cmd, "args": args}));
        }
        None => {
            servers.remove(ENTRY);
            servers.remove(BROWSER_ENTRY);
        }
    }
    write_with_backup(path, &(serde_json::to_string_pretty(&root).unwrap_or_default() + "\n"))
}

// ---------- Codex ----------

fn toml_has_entry(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else { return false };
    let Ok(doc) = text.parse::<toml_edit::DocumentMut>() else { return false };
    doc.get("mcp_servers").and_then(|t| t.get(ENTRY)).is_some()
}

fn edit_codex(path: &Path, entry: Option<(&str, &str)>) -> Result<(), String> {
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut doc = text
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| format!("{} isn't valid TOML ({e}); fix it first.", path.display()))?;
    match entry {
        Some((url, token)) => {
            if !doc.contains_table("mcp_servers") {
                let mut t = toml_edit::Table::new();
                t.set_implicit(true);
                doc.insert("mcp_servers", toml_edit::Item::Table(t));
            }
            let servers = doc["mcp_servers"].as_table_mut().ok_or("mcp_servers in config.toml isn't a table.")?;
            let mut t = toml_edit::Table::new();
            t.insert("url", toml_edit::value(url));
            let mut headers = toml_edit::InlineTable::new();
            headers.insert("Authorization", format!("Bearer {token}").into());
            headers.insert("X-Keyhold-Agent", "Codex".into());
            t.insert("http_headers", toml_edit::value(headers));
            servers.insert(ENTRY, toml_edit::Item::Table(t));
            let (cmd, args) = browser_command();
            let mut b = toml_edit::Table::new();
            b.insert("command", toml_edit::value(cmd));
            let mut arr = toml_edit::Array::new();
            for a in args {
                arr.push(a);
            }
            b.insert("args", toml_edit::value(arr));
            servers.insert(BROWSER_ENTRY, toml_edit::Item::Table(b));
        }
        None => {
            if let Some(servers) = doc.get_mut("mcp_servers").and_then(|s| s.as_table_mut()) {
                servers.remove(ENTRY);
                servers.remove(BROWSER_ENTRY);
            }
        }
    }
    write_with_backup(path, &doc.to_string())
}

/// Keeps one `.keyhold-backup` copy of the user's config from before Keyhold's first edit.
fn write_with_backup(path: &Path, contents: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    // The backup holds the same token-free original, but keep it private too.
    let backup = path.with_extension(format!(
        "{}.keyhold-backup",
        path.extension().and_then(|e| e.to_str()).unwrap_or("")
    ));
    if path.exists() && !backup.exists() {
        let original = fs::read(path).map_err(|e| format!("Couldn't back up {}: {e}", path.display()))?;
        write_private(&backup, &original)?;
    }
    write_private(path, contents.as_bytes())
}

/// Atomically replaces `path`. The file holds the agent token, so on macOS it is created
/// readable by its owner only (Windows already restricts per-user files to that user).
pub fn write_private(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write;
    // Write through symlinks (dotfile managers link these configs) instead of replacing them.
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let path = resolved.as_path();
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("keyhold-tmp");
    // A leftover temp file would keep its old permissions; start fresh, and refuse to
    // follow anything planted in its place between the delete and the create.
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(|e| e.to_string())?;
    let written = f.write_all(contents).and_then(|_| f.sync_all());
    drop(f);
    // Never leave the temp file behind: for an export it holds every password in clear.
    let result = written
        .map_err(|e| e.to_string())
        .and_then(|_| fs::rename(&tmp, path).map_err(|e| format!("Couldn't write {}: {e}. Is it open in another app?", path.display())));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "http://127.0.0.1:7457/mcp";

    #[test]
    fn codex_connect_keeps_other_settings_and_disconnect_removes_only_ours() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = "# my settings\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"other-mcp\"\n";
        fs::write(&path, original).unwrap();

        edit_codex(&path, Some((URL, "tok"))).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("# my settings") && text.contains("[mcp_servers.other]"));
        assert!(text.contains(&format!("[mcp_servers.{ENTRY}]")));
        assert!(text.contains(&format!("[mcp_servers.{BROWSER_ENTRY}]")) && text.contains("--cdp-endpoint"), "{text}");
        assert!(text.contains(r#"http_headers = { Authorization = "Bearer tok", X-Keyhold-Agent = "Codex" }"#), "{text}");
        assert!(toml_has_entry(&path));

        edit_codex(&path, None).unwrap();
        assert!(!toml_has_entry(&path));
        assert!(fs::read_to_string(&path).unwrap().contains("[mcp_servers.other]"));
        assert_eq!(fs::read_to_string(dir.path().join("config.toml.keyhold-backup")).unwrap(), original);
    }

    #[test]
    fn codex_connect_creates_a_missing_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        edit_codex(&path, Some((URL, "tok"))).unwrap();
        assert!(toml_has_entry(&path));
    }

    #[test]
    fn cursor_connect_keeps_key_order_and_other_servers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.json");
        fs::write(&path, r#"{"zeta": 1, "mcpServers": {"other": {"command": "x"}}, "alpha": 2}"#).unwrap();
        edit_json(&path, Some((URL, "tok", "Cursor"))).unwrap();
        let v: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["zeta", "mcpServers", "alpha"]);
        assert_eq!(v["mcpServers"][ENTRY]["headers"]["Authorization"], "Bearer tok");
        assert_eq!(v["mcpServers"]["other"]["command"], "x");
        edit_json(&path, None).unwrap();
        assert!(!json_has_entry(&path, &["mcpServers"]));
    }

    #[test]
    fn non_object_json_config_does_not_crash_detection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.json");
        fs::write(&path, "[]").unwrap();
        assert!(!json_has_entry(&path, &["mcpServers"]));
        fs::write(&path, r#"{"mcpServers": 5}"#).unwrap();
        assert!(!json_has_entry(&path, &["mcpServers"]));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_config_stays_a_symlink_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("dotfiles-mcp.json");
        fs::write(&real, "{}").unwrap();
        let link = dir.path().join("mcp.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        edit_json(&link, Some((URL, "tok", "Cursor"))).unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert!(json_has_entry(&real, &["mcpServers"]));
        assert_eq!(fs::metadata(&real).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn a_failed_write_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        // A directory in the way makes the final rename fail.
        let target = dir.path().join("export.csv");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("keep"), "x").unwrap();
        assert!(write_private(&target, b"secret,row").is_err());
        assert!(!dir.path().join("export.keyhold-tmp").exists());
    }

    #[test]
    fn invalid_config_is_reported_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.json");
        fs::write(&path, "{ not json").unwrap();
        assert!(edit_json(&path, Some((URL, "tok", "Cursor"))).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ not json");
    }
}
