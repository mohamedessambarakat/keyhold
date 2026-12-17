# Keyhold

A minimal local password manager with built-in 2FA codes. Desktop app for Windows and macOS (Tauri 2). By essam.

## Use it

```
npm install
npm run tauri dev      # run
npm run tauri build    # installer in src-tauri/target/release/bundle
```

## How your data is protected

- One encrypted file: `vault.keyhold` in the app data folder (Windows: `%APPDATA%\com.essam.keyhold`, macOS: `~/Library/Application Support/com.essam.keyhold`).
- The master password goes through Argon2id (64 MiB, 3 passes) to make the key. The vault is encrypted with XChaCha20-Poly1305. The file header (key settings and salt) is authenticated, so tampering makes the file refuse to open.
- The master password can't be recovered. Losing it means losing the vault.
- Locks after 5 minutes idle, or with Ctrl+L. Copied passwords and codes leave the clipboard after 30 seconds and stay out of clipboard history.
- Back up `vault.keyhold` by copying it. The copy is useless without the master password.

## Folders

| Folder | What's in it |
| --- | --- |
| `ui/` | The screens: HTML, TypeScript and CSS |
| `src-tauri/` | The desktop app in Rust. `src/vault.rs` is the encrypted file, `src/totp.rs` the 2FA codes, `src/lib.rs` the commands the screens call |
| `docs/` | Feature map and other docs |

## Checks

```
cd src-tauri && cargo test && cargo clippy --all-targets -- -D warnings
npm run build
```
