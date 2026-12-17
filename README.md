# Keyhold

A minimal local password manager with built-in 2FA codes. Desktop app for Windows and macOS (Tauri 2). By essam.

<p>
  <a href="https://github.com/mohamedessambarakat/keyhold/releases/latest/download/Keyhold-Windows-Setup.exe"><img alt="Download for Windows" src="https://img.shields.io/badge/Download_for-Windows-3ddc97?style=for-the-badge&logo=windows&logoColor=white&labelColor=17191b"></a>
  &nbsp;
  <a href="https://github.com/mohamedessambarakat/keyhold/releases/latest/download/Keyhold-macOS.dmg"><img alt="Download for macOS" src="https://img.shields.io/badge/Download_for-macOS-3ddc97?style=for-the-badge&logo=apple&logoColor=white&labelColor=17191b"></a>
</p>


> **Early personal project.** Keyhold has not had an independent security audit. See [SECURITY.md](SECURITY.md), and keep a backup of your vault.

## Install

Use the download buttons above, or pick a file from the [latest release](https://github.com/mohamedessambarakat/keyhold/releases/latest).

**Windows:** run `Keyhold-Windows-Setup.exe`. The installer isn't code-signed, so Windows SmartScreen may say it "protected your PC". Click **More info**, then **Run anyway**.

**macOS** (Apple silicon and Intel): open `Keyhold-macOS.dmg` and drag Keyhold to Applications. The app isn't notarized by Apple, so the first launch is blocked. Right-click Keyhold in Applications, choose **Open**, then **Open** again. If macOS says the app is damaged, run this once in Terminal, then open it normally:

```
xattr -dr com.apple.quarantine /Applications/Keyhold.app
```

## Build from source

Needs Node 24+ and Rust (stable). Dev builds (`npm run tauri dev`) keep their data in a separate `com.essam.keyhold.dev` folder and use port 7458, so they never touch an installed Keyhold.

```
npm install
npm run tauri dev      # run
npm run tauri build    # installer in src-tauri/target/release/bundle
```

## Updates

Keyhold checks for a new version when it starts. When one is available, an **Update** pill appears next to its name. Settings → Updates installs it and restarts Keyhold. Updates are signed, and Keyhold refuses any file whose signature doesn't match.

## Settings

The gear next to **Lock** opens Settings:
- **Change master password.** Re-encrypts the vault under the new password. Backups you saved earlier keep opening with the old one.
- **Import.** Reads a CSV export from Bitwarden, 1Password, LastPass, Chrome, Edge or Firefox. Logins already in Keyhold are skipped, and the toast offers Undo. Imported logins aren't shared with agents. Delete the CSV afterwards.
- **Encrypted backup.** Saves a copy of the vault wherever you choose. It opens with your master password.
- **Export as CSV.** Every login in plain text, in Bitwarden's format, for moving to another password manager. It asks for your master password first. Delete the file after importing it.

## How your data is protected

- One encrypted file: `vault.keyhold` in the app data folder (Windows: `%APPDATA%\com.essam.keyhold`, macOS: `~/Library/Application Support/com.essam.keyhold`).
- The master password goes through Argon2id (64 MiB, 3 passes) to make the key. The vault is encrypted with XChaCha20-Poly1305. The file header (key settings and salt) is authenticated, so tampering makes the file refuse to open.
- The master password can't be recovered. Losing it means losing the vault.
- Locks after 5 minutes away from the computer (no keyboard or mouse anywhere), as soon as the computer wakes from sleep, or with Ctrl+L. Agent requests never keep it unlocked. Copied passwords and codes leave the clipboard after 30 seconds and stay out of clipboard history.
- Back up `vault.keyhold` by copying it. The copy is useless without the master password.

## Agent access

AI agents (Claude Code, Codex, Cursor or any MCP-capable agent) can *use* your logins without ever seeing the passwords.

1. Open **Agent access** in the sidebar and click **Connect** next to your agent, once. Start a new agent session.
2. Save a login and leave **Let agents use this** on. Keyhold recognizes the kind of secret by itself:
   - **API keys** (GitHub, OpenAI, Anthropic, Gemini, Stripe, Vercel, Cloudflare, Instagram/Facebook Graph): the agent calls `http_request`, and Keyhold sends the key to that service's API only.
   - **Website logins** (for example your Instagram password, off until you switch it on): the agent calls `open_browser`, goes to the sign-in page in Keyhold's browser with its own browser tool, then calls `log_in`. Keyhold shows you the exact page and waits for **Allow**. Then it checks the page is really that site (https, same owner) and fills the username, password and 2FA code itself. Change-password and sign-up pages are refused.
3. Keys Keyhold doesn't recognize: the agent asks with `request_access`, and you approve it in one click under Agent access.

Website logins need Google Chrome or Microsoft Edge. Keyhold runs it with its own profile, so it never touches your everyday browser. That profile starts empty each time and is wiped when Keyhold locks, so no logged-in session outlives the unlocked vault. Agents can only open it while Keyhold is unlocked. Agent access listens on `127.0.0.1:7457`, this computer only.

Keyhold sends each request over HTTPS to the approved host only, attaches the password itself and removes it from the response. Scripts can use the same access at `http://127.0.0.1:7457/proxy/<name>/<path>` with the `X-Keyhold-Token` header.

What it does not protect against:
- An approved API that exposes the credential in a transformed form Keyhold can't recognise.
- A malicious program on this computer reading the agent token from an agent's config. That token only lets it *use* approved access while Keyhold is unlocked, never read passwords. **Reset agent token** cuts every agent off.
- Website logins: the agent drives the same browser Keyhold fills. The password never appears in the agent's chat or tool results, but an agent deliberately scripting the page could read a filled field, and once logged in it can do anything you can on that site. That's why each login needs your approval. Keyhold's browser runs on a localhost port while it's open (it closes when Keyhold locks), so other programs on this computer could drive it meanwhile.
- Agents that can run shell commands as you are not sandboxed by Keyhold. They could read Keyhold's files or script its window. "Use without seeing" holds for the MCP tools, not for an agent with full control of your account.
- "Use" means everything the credential allows, including creating new keys through that API. New keys come back unhidden.
- Hosts shared by many owners (for example `storage.googleapis.com`) can lead the request to content someone else controls. Approve specific API hosts.
- Hiding the secret in responses is best effort. Keyhold replaces whole copies and blocks any response holding an 8-character piece in a common encoding. Passwords shorter than 8 characters only get the whole-copy check.

## Folders

| Folder | What's in it |
| --- | --- |
| `ui/` | The screens: HTML, TypeScript and CSS |
| `src-tauri/` | The desktop app in Rust. `src/vault.rs` is the encrypted file, `src/totp.rs` the 2FA codes, `src/agent.rs` the agent server, `src/connect.rs` the agent configs, `src/lib.rs` and `src/agent_commands.rs` the commands the screens call |
| `assets/` | Source artwork (the app icon) |
| `docs/` | Feature map and other docs |
| `.github/` | Automatic checks (tests and lint on Windows and macOS) |

## Checks

```
cd src-tauri && cargo test && cargo clippy --all-targets -- -D warnings
npm run build
```

## License

MIT. See [LICENSE](LICENSE).
