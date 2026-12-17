//! The encrypted vault file.
//!
//! On disk the vault is a small JSON envelope: Argon2id parameters, a salt, a nonce and the
//! XChaCha20-Poly1305 ciphertext of the item list. The envelope header is bound to the
//! ciphertext as associated data, so nobody can weaken the KDF settings without the file
//! failing to open.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use base64ct::{Base64, Encoding};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MIN_PASSWORD_LEN: usize = 10;
const FORMAT: &str = "keyhold-vault";
const VERSION: u32 = 1;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    AlreadyExists,
    NotFound,
    PasswordTooShort,
    WrongPasswordOrDamaged,
    Corrupt(String),
    Invalid(String),
    Io(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::AlreadyExists => write!(f, "A vault already exists here."),
            Error::NotFound => write!(f, "No vault found. Create one first."),
            Error::PasswordTooShort => {
                write!(f, "Use at least {MIN_PASSWORD_LEN} characters for the master password.")
            }
            Error::WrongPasswordOrDamaged => {
                write!(f, "Wrong master password, or the vault file is damaged.")
            }
            Error::Corrupt(why) => write!(f, "The vault file can't be read: {why}"),
            Error::Invalid(why) => write!(f, "{why}"),
            Error::Io(why) => write!(f, "Couldn't access the vault file: {why}"),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    /// otpauth:// link or base32 key; empty when the login has no 2FA.
    pub totp: String,
    pub notes: String,
    pub updated_at: u64,
}

/// Never prints the secrets, so a stray `{:?}` can't leak them into a log.
impl std::fmt::Debug for Item {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Item").field("id", &self.id).field("title", &self.title).finish_non_exhaustive()
    }
}

#[derive(Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Contents {
    items: Vec<Item>,
    /// Added after v1 shipped; older vaults simply have none.
    #[serde(default)]
    grants: Vec<Grant>,
}

/// How a credential is attached to an outgoing request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Auth {
    /// `Authorization: Bearer <password>`
    Bearer,
    /// `Authorization: Basic base64(username:password)`
    Basic,
    /// `<name>: <password>`
    Header { name: String },
    /// `?<name>=<password>`
    Query { name: String },
    /// A website login: Keyhold types it into Keyhold's browser on this site only.
    Website,
}

/// The user's approval for agents to use one login's password with one host.
#[derive(Clone, Debug, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    pub id: String,
    /// What agents call it, e.g. `github`.
    pub name: String,
    pub item_id: String,
    /// The only host the password is ever sent to, e.g. `api.github.com`.
    pub host: String,
    pub auth: Auth,
    pub created_at: u64,
    /// Set when a response held part of the secret; agents can't use it until the user
    /// resumes it, so leak checks can't be used to guess the secret piece by piece.
    #[serde(default)]
    pub paused: bool,
    /// Created by the login's own "Let agents use this" switch. Only these follow the
    /// switch; access the user approved by hand is never rewritten by editing the login.
    #[serde(default)]
    pub auto: bool,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Kdf {
    m_kib: u32,
    t: u32,
    p: u32,
}

const DEFAULT_KDF: Kdf = Kdf { m_kib: 64 * 1024, t: 3, p: 4 };

#[derive(Serialize, Deserialize)]
struct Envelope {
    format: String,
    version: u32,
    kdf: Kdf,
    salt: String,
    nonce: String,
    ciphertext: String,
}

/// An unlocked vault. Dropping it wipes the key and the decrypted items from memory.
pub struct Vault {
    path: PathBuf,
    kdf: Kdf,
    salt: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    contents: Contents,
}

impl Vault {
    pub fn create(path: &Path, password: &str) -> Result<Vault, Error> {
        Self::create_with_kdf(path, password, DEFAULT_KDF)
    }

    fn create_with_kdf(path: &Path, password: &str, kdf: Kdf) -> Result<Vault, Error> {
        if password.chars().count() < MIN_PASSWORD_LEN {
            return Err(Error::PasswordTooShort);
        }
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        // An empty file is what an older Keyhold left when it was stopped mid-create.
        if fs::metadata(path).is_ok_and(|m| m.len() == 0) {
            fs::remove_file(path)?;
        }
        if exists(path) {
            return Err(Error::AlreadyExists);
        }
        let mut salt = [0u8; 16];
        random(&mut salt);
        let key = derive_key(password, &salt, kdf)?;
        let vault = Vault { path: path.to_path_buf(), kdf, salt, key, contents: Contents::default() };
        // The finished file is written aside, then linked into place in one step that fails
        // if a vault appeared meanwhile: the path never holds a half-made vault, and two
        // creates can never both succeed.
        // A name of its own, so two creates at once can't link each other's file.
        let tmp = path.with_extension(format!("keyhold.new-{}", uuid::Uuid::new_v4()));
        let linked = write_atomic(&tmp, &vault.encrypted_bytes()?).and_then(|()| {
            fs::hard_link(&tmp, path).map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => Error::AlreadyExists,
                _ => e.into(),
            })
        });
        let _ = fs::remove_file(&tmp);
        linked?;
        Ok(vault)
    }

    pub fn open(path: &Path, password: &str) -> Result<Vault, Error> {
        let raw = match fs::read(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Error::NotFound),
            Err(e) => return Err(e.into()),
        };
        let env: Envelope =
            serde_json::from_slice(&raw).map_err(|e| Error::Corrupt(e.to_string()))?;
        if env.format != FORMAT || env.version != VERSION {
            return Err(Error::Corrupt("unknown file format or version".into()));
        }
        let salt: [u8; 16] = decode(&env.salt)?
            .try_into()
            .map_err(|_| Error::Corrupt("bad salt".into()))?;
        let nonce: [u8; 24] = decode(&env.nonce)?
            .try_into()
            .map_err(|_| Error::Corrupt("bad nonce".into()))?;
        let ciphertext = decode(&env.ciphertext)?;

        let key = derive_key(password, &salt, env.kdf)?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let aad = header_aad(env.kdf, &salt);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(&XNonce::from(nonce), Payload { msg: &ciphertext, aad: &aad })
                .map_err(|_| Error::WrongPasswordOrDamaged)?,
        );
        let contents: Contents =
            serde_json::from_slice(&plaintext).map_err(|e| Error::Corrupt(e.to_string()))?;
        Ok(Vault { path: path.to_path_buf(), kdf: env.kdf, salt, key, contents })
    }

    /// A fast-to-open vault for other modules' tests.
    #[cfg(test)]
    pub(crate) fn create_for_tests(path: &Path) -> Vault {
        Self::create_with_kdf(path, "test password 123", Kdf { m_kib: 8 * 1024, t: 1, p: 1 }).unwrap()
    }

    pub fn items(&self) -> &[Item] {
        &self.contents.items
    }

    pub fn item(&self, id: &str) -> Option<&Item> {
        self.contents.items.iter().find(|i| i.id == id)
    }

    /// Inserts the item, or replaces the one with the same id, then saves.
    /// On a failed save memory is rolled back, so it never drifts from the file.
    pub fn upsert(&mut self, item: Item) -> Result<(), Error> {
        let previous = match self.contents.items.iter_mut().find(|i| i.id == item.id) {
            Some(existing) => Some(std::mem::replace(existing, item.clone())),
            None => {
                self.contents.items.push(item.clone());
                None
            }
        };
        if let Err(e) = self.save() {
            let pos = self.contents.items.iter().position(|i| i.id == item.id).expect("just inserted");
            match previous {
                Some(old) => self.contents.items[pos] = old,
                None => drop(self.contents.items.remove(pos)),
            }
            return Err(e);
        }
        Ok(())
    }

    /// Adds many items with one save (an import). All or nothing: on a failed save memory
    /// is rolled back.
    pub fn add_many(&mut self, items: Vec<Item>) -> Result<(), Error> {
        let before = self.contents.items.len();
        self.contents.items.extend(items);
        if let Err(e) = self.save() {
            self.contents.items.truncate(before);
            return Err(e);
        }
        Ok(())
    }

    /// Removes these items and any agent access to them with one save (undoing an import).
    /// Returns how many were removed.
    pub fn remove_many(&mut self, ids: &[String]) -> Result<usize, Error> {
        let items_before = self.contents.items.clone();
        let grants_before = self.contents.grants.clone();
        self.contents.items.retain(|i| !ids.contains(&i.id));
        self.contents.grants.retain(|g| !ids.contains(&g.item_id));
        let removed = items_before.len() - self.contents.items.len();
        if removed == 0 {
            return Ok(0);
        }
        if let Err(e) = self.save() {
            self.contents.items = items_before;
            self.contents.grants = grants_before;
            return Err(e);
        }
        Ok(removed)
    }

    /// Removes the item and any agent access to it, then saves; returns the item so the
    /// caller can offer Undo.
    pub fn remove(&mut self, id: &str) -> Result<Option<Item>, Error> {
        let Some(pos) = self.contents.items.iter().position(|i| i.id == id) else {
            return Ok(None);
        };
        let removed = self.contents.items.remove(pos);
        let grants_before = self.contents.grants.clone();
        self.contents.grants.retain(|g| g.item_id != id);
        if let Err(e) = self.save() {
            self.contents.items.insert(pos, removed);
            self.contents.grants = grants_before;
            return Err(e);
        }
        Ok(Some(removed))
    }

    pub fn grants(&self) -> &[Grant] {
        &self.contents.grants
    }

    pub fn grant_by_name(&self, name: &str) -> Option<&Grant> {
        self.contents.grants.iter().find(|g| g.name == name)
    }

    /// Adds a grant; names are unique so agents can refer to them unambiguously.
    pub fn add_grant(&mut self, grant: Grant) -> Result<(), Error> {
        if self.grant_by_name(&grant.name).is_some() {
            return Err(Error::Invalid(format!("Access named \"{}\" already exists.", grant.name)));
        }
        if self.item(&grant.item_id).is_none() {
            return Err(Error::Invalid("That login no longer exists.".into()));
        }
        self.contents.grants.push(grant);
        if let Err(e) = self.save() {
            self.contents.grants.pop();
            return Err(e);
        }
        Ok(())
    }

    /// Makes one login's agent access match `desired` (name, host, auth): `None` removes it.
    /// An existing grant for the same host is kept as is, pause included, so re-saving a
    /// login never silently resumes access. Returns the name agents use, if shared.
    pub fn set_item_sharing(&mut self, item_id: &str, desired: Option<(&str, &str, Auth)>) -> Result<Option<String>, Error> {
        let before = self.contents.grants.clone();
        let mine = |g: &Grant| g.item_id == item_id && g.auto;
        let result = match desired {
            None => {
                self.contents.grants.retain(|g| !mine(g));
                None
            }
            Some((name, host, auth)) => {
                if let Some(g) = self.contents.grants.iter().find(|g| mine(g) && g.host == host && g.auth == auth) {
                    let name = g.name.clone();
                    self.contents.grants.retain(|g| !mine(g) || (g.host == host && g.auth == auth));
                    Some(name)
                } else {
                    self.contents.grants.retain(|g| !mine(g));
                    // Two GitHub tokens become github and github-2.
                    let mut unique = name.to_string();
                    let mut n = 2;
                    while self.grant_by_name(&unique).is_some() {
                        unique = format!("{name}-{n}");
                        n += 1;
                    }
                    let mut id = [0u8; 16];
                    random(&mut id);
                    self.contents.grants.push(Grant {
                        id: id.iter().map(|b| format!("{b:02x}")).collect(),
                        name: unique.clone(),
                        item_id: item_id.into(),
                        host: host.into(),
                        auth,
                        created_at: 0,
                        paused: false,
                        auto: true,
                    });
                    Some(unique)
                }
            }
        };
        let changed = self.contents.grants.len() != before.len()
            || self.contents.grants.iter().zip(&before).any(|(a, b)| a.id != b.id);
        if changed && let Err(e) = self.save() {
            self.contents.grants = before;
            return Err(e);
        }
        Ok(result)
    }

    /// This login's agent access: its switch-made grant first, else one approved by hand.
    pub fn item_sharing(&self, item_id: &str) -> Option<&Grant> {
        let of_item = || self.contents.grants.iter().filter(|g| g.item_id == item_id);
        of_item().find(|g| g.auto).or_else(|| of_item().next())
    }

    pub fn set_grant_paused(&mut self, id: &str, paused: bool) -> Result<(), Error> {
        let Some(g) = self.contents.grants.iter_mut().find(|g| g.id == id) else { return Ok(()) };
        let before = g.paused;
        g.paused = paused;
        if let Err(e) = self.save() {
            if let Some(g) = self.contents.grants.iter_mut().find(|g| g.id == id) {
                g.paused = before;
            }
            return Err(e);
        }
        Ok(())
    }

    pub fn remove_grant(&mut self, id: &str) -> Result<(), Error> {
        let Some(pos) = self.contents.grants.iter().position(|g| g.id == id) else { return Ok(()) };
        let removed = self.contents.grants.remove(pos);
        if let Err(e) = self.save() {
            self.contents.grants.insert(pos, removed);
            return Err(e);
        }
        Ok(())
    }

    /// What checking or changing the master password needs, copied out so the slow
    /// Argon2id work can run without holding the vault lock.
    pub fn key_check(&self) -> KeyCheck {
        KeyCheck { salt: self.salt, kdf: self.kdf, key: self.key.clone() }
    }

    /// Swaps in a key prepared by [`KeyCheck::rekey`] and saves. Refused if the vault was
    /// re-keyed by someone else in the meantime.
    pub fn apply_rekey(&mut self, rekey: Rekey) -> Result<(), Error> {
        if !keys_equal(&self.key, &rekey.old_key) {
            return Err(Error::Invalid("The master password changed meanwhile. Try again.".into()));
        }
        let old = (self.salt, std::mem::replace(&mut self.key, rekey.key), self.kdf);
        self.salt = rekey.salt;
        self.kdf = DEFAULT_KDF;
        if let Err(e) = self.save() {
            (self.salt, self.key, self.kdf) = old;
            return Err(e);
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn verify_password(&self, password: &str) -> bool {
        self.key_check().verify(password)
    }

    /// Re-encrypts the vault under a new master password, with a fresh salt. The app splits
    /// this into key_check / rekey / apply_rekey to keep the lock short; tests use this.
    #[cfg(test)]
    pub fn change_password(&mut self, current: &str, new: &str) -> Result<(), Error> {
        let rekey = self.key_check().rekey(current, new)?;
        self.apply_rekey(rekey)
    }

    /// Writes an encrypted copy of the vault to `dest`. It opens with the same master password.
    pub fn export_backup(&self, dest: &Path) -> Result<(), Error> {
        write_atomic(dest, &self.encrypted_bytes()?)
    }

    /// Every login as CSV in Bitwarden's import format, which most password managers read.
    /// The result is plain text: the caller must make sure the user meant it.
    pub fn export_csv(&self) -> Zeroizing<String> {
        const HEADER: &str = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n";
        // Sized up front and written in place: temporaries or a growing buffer would leave
        // plaintext copies behind in freed memory.
        let size: usize = self.contents.items.iter().map(|i| {
            2 * (i.title.len() + i.notes.len() + i.url.len() + i.username.len() + i.password.len() + i.totp.len()) + 40
        }).sum();
        let mut out = Zeroizing::new(String::with_capacity(HEADER.len() + size));
        out.push_str(HEADER);
        let quoted = |out: &mut String, s: &str| {
            out.push('"');
            for c in s.chars() {
                if c == '"' {
                    out.push('"');
                }
                out.push(c);
            }
            out.push('"');
        };
        for i in &self.contents.items {
            out.push_str(",,login,");
            quoted(&mut out, &i.title);
            out.push(',');
            quoted(&mut out, &i.notes);
            out.push_str(",,0,");
            for (n, f) in [&i.url, &i.username, &i.password, &i.totp].into_iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                quoted(&mut out, f);
            }
            out.push('\n');
        }
        out
    }

    fn encrypted_bytes(&self) -> Result<Vec<u8>, Error> {
        // Size the buffer up front: a growing Vec would leave stale plaintext copies in freed memory.
        let estimate: usize = self.contents.items.iter().map(|i| {
            i.id.len() + i.title.len() + i.username.len() + i.password.len() + i.url.len() + i.totp.len() + i.notes.len()
        }).sum();
        let mut plaintext = Zeroizing::new(Vec::with_capacity(estimate * 2 + 256 * (self.contents.items.len() + 1)));
        serde_json::to_writer(&mut *plaintext, &self.contents).map_err(|e| Error::Corrupt(e.to_string()))?;
        let mut nonce = [0u8; 24];
        random(&mut nonce);
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        let aad = header_aad(self.kdf, &self.salt);
        let ciphertext = cipher
            .encrypt(&XNonce::from(nonce), Payload { msg: &plaintext, aad: &aad })
            .map_err(|_| Error::Corrupt("encryption failed".into()))?;
        let env = Envelope {
            format: FORMAT.into(),
            version: VERSION,
            kdf: self.kdf,
            salt: Base64::encode_string(&self.salt),
            nonce: Base64::encode_string(&nonce),
            ciphertext: Base64::encode_string(&ciphertext),
        };
        serde_json::to_vec(&env).map_err(|e| Error::Corrupt(e.to_string()))
    }

    /// Encrypts with a fresh nonce and replaces the file atomically, so a crash mid-save
    /// leaves the previous vault intact.
    fn save(&self) -> Result<(), Error> {
        write_atomic(&self.path, &self.encrypted_bytes()?)
    }
}

/// Whether a vault file is there. An empty file doesn't count: it's an abandoned create.
pub fn exists(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.len() > 0)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("keyhold.tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub struct KeyCheck {
    salt: [u8; 16],
    kdf: Kdf,
    key: Zeroizing<[u8; 32]>,
}

pub struct Rekey {
    old_key: Zeroizing<[u8; 32]>,
    salt: [u8; 16],
    key: Zeroizing<[u8; 32]>,
}

impl KeyCheck {
    /// Whether `password` is the vault's master password. Slow (Argon2id) by design.
    pub fn verify(&self, password: &str) -> bool {
        derive_key(password, &self.salt, self.kdf).is_ok_and(|k| keys_equal(&k, &self.key))
    }

    /// Checks the current password and derives the key for the new one, with a fresh salt.
    pub fn rekey(self, current: &str, new: &str) -> Result<Rekey, Error> {
        if !self.verify(current) {
            return Err(Error::Invalid("Your current master password isn't right.".into()));
        }
        if new.chars().count() < MIN_PASSWORD_LEN {
            return Err(Error::PasswordTooShort);
        }
        let mut salt = [0u8; 16];
        random(&mut salt);
        let key = derive_key(new, &salt, DEFAULT_KDF)?;
        Ok(Rekey { old_key: self.key, salt, key })
    }
}

fn keys_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn header_aad(kdf: Kdf, salt: &[u8]) -> Vec<u8> {
    format!(
        "{FORMAT}:v{VERSION}:argon2id:{}:{}:{}:{}",
        kdf.m_kib,
        kdf.t,
        kdf.p,
        Base64::encode_string(salt)
    )
    .into_bytes()
}

fn derive_key(password: &str, salt: &[u8], kdf: Kdf) -> Result<Zeroizing<[u8; 32]>, Error> {
    // Refuse settings an attacker could plant to make the file cheap to brute-force,
    // or so large that opening it exhausts memory.
    if !(8 * 1024..=1024 * 1024).contains(&kdf.m_kib) || !(1..=10).contains(&kdf.t) || !(1..=16).contains(&kdf.p)
    {
        return Err(Error::Corrupt("unsupported key settings".into()));
    }
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32))
        .map_err(|e| Error::Corrupt(e.to_string()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|e| Error::Corrupt(e.to_string()))?;
    Ok(key)
}

fn decode(s: &str) -> Result<Vec<u8>, Error> {
    Base64::decode_vec(s).map_err(|_| Error::Corrupt("bad base64".into()))
}

fn random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("the OS random number generator is unavailable");
}

#[cfg(test)]
mod tests {
    use super::*;

    // Small KDF settings keep the tests fast; the format and checks are the same.
    const TEST_KDF: Kdf = Kdf { m_kib: 8 * 1024, t: 1, p: 1 };
    const PW: &str = "correct horse battery";

    fn new_vault(dir: &tempfile::TempDir) -> (PathBuf, Vault) {
        let path = dir.path().join("vault.keyhold");
        let vault = Vault::create_with_kdf(&path, PW, TEST_KDF).unwrap();
        (path, vault)
    }

    fn login(id: &str) -> Item {
        let mut item = Item::default();
        item.id = id.into();
        item.title = "GitHub".into();
        item.username = "user@example.com".into();
        item.password = "s3cret-pass".into();
        item
    }

    #[test]
    fn saved_items_come_back_after_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = new_vault(&dir);
        vault.upsert(login("a")).unwrap();
        drop(vault);

        let reopened = Vault::open(&path, PW).unwrap();
        assert_eq!(reopened.items().len(), 1);
        assert_eq!(reopened.item("a").unwrap().password, "s3cret-pass");
    }

    #[test]
    fn add_many_and_remove_many_save_once_and_survive_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = new_vault(&dir);
        vault.upsert(login("keep")).unwrap();
        vault.add_many(vec![login("x"), login("y")]).unwrap();
        drop(vault);
        let mut vault = Vault::open(&path, PW).unwrap();
        assert_eq!(vault.items().len(), 3);
        assert_eq!(vault.remove_many(&["x".into(), "y".into(), "gone".into()]).unwrap(), 2);
        drop(vault);
        let vault = Vault::open(&path, PW).unwrap();
        assert_eq!(vault.items().iter().map(|i| i.id.as_str()).collect::<Vec<_>>(), ["keep"]);
    }

    #[test]
    fn export_csv_imports_back_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let (_, mut vault) = new_vault(&dir);
        let mut tricky = login("t");
        tricky.title = "Quote \"and\", comma".into();
        tricky.notes = "two\nlines".into();
        tricky.totp = "JBSWY3DPEHPK3PXP".into();
        vault.add_many(vec![login("a"), tricky]).unwrap();
        let back = crate::import::logins_from_csv(&vault.export_csv()).unwrap();
        assert_eq!(back.skipped, 0);
        for (orig, got) in vault.items().iter().zip(&back.items) {
            assert_eq!(
                (&orig.title, &orig.username, &orig.password, &orig.url, &orig.totp, &orig.notes),
                (&got.title, &got.username, &got.password, &got.url, &got.totp, &got.notes)
            );
        }
    }

    #[test]
    fn file_on_disk_does_not_contain_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = new_vault(&dir);
        vault.upsert(login("a")).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("s3cret-pass"));
        assert!(!raw.contains("user@example.com"));
    }

    #[test]
    fn wrong_password_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = new_vault(&dir);
        assert_eq!(Vault::open(&path, "not the password").err(), Some(Error::WrongPasswordOrDamaged));
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = new_vault(&dir);
        vault.upsert(login("a")).unwrap();
        let mut env: Envelope = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let mut ct = decode(&env.ciphertext).unwrap();
        ct[0] ^= 1;
        env.ciphertext = Base64::encode_string(&ct);
        fs::write(&path, serde_json::to_vec(&env).unwrap()).unwrap();
        assert_eq!(Vault::open(&path, PW).err(), Some(Error::WrongPasswordOrDamaged));
    }

    #[test]
    fn weakened_kdf_settings_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = new_vault(&dir);
        let mut env: Envelope = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        env.kdf.t = 2; // valid range, but not what the ciphertext was bound to
        fs::write(&path, serde_json::to_vec(&env).unwrap()).unwrap();
        assert_eq!(Vault::open(&path, PW).err(), Some(Error::WrongPasswordOrDamaged));
    }

    #[test]
    fn short_master_password_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.keyhold");
        assert_eq!(Vault::create_with_kdf(&path, "short", TEST_KDF).err(), Some(Error::PasswordTooShort));
        assert!(!path.exists());
    }

    #[test]
    fn an_empty_file_from_an_interrupted_create_does_not_block_a_new_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.keyhold");
        fs::write(&path, b"").unwrap();
        assert!(!exists(&path));
        Vault::create_with_kdf(&path, PW, TEST_KDF).unwrap();
        assert!(exists(&path));
        assert!(Vault::open(&path, PW).is_ok());
        // Nothing is left beside it.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn create_refuses_to_overwrite_an_existing_vault() {
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = new_vault(&dir);
        assert_eq!(Vault::create_with_kdf(&path, PW, TEST_KDF).err(), Some(Error::AlreadyExists));
    }

    #[test]
    fn remove_returns_the_item_and_upsert_restores_it() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = new_vault(&dir);
        vault.upsert(login("a")).unwrap();
        let removed = vault.remove("a").unwrap().unwrap();
        assert!(Vault::open(&path, PW).unwrap().items().is_empty());
        vault.upsert(removed).unwrap();
        assert_eq!(Vault::open(&path, PW).unwrap().item("a").unwrap().title, "GitHub");
    }

    fn grant(name: &str, item_id: &str) -> Grant {
        Grant {
            id: format!("g-{name}"),
            name: name.into(),
            item_id: item_id.into(),
            host: "api.example.com".into(),
            auth: Auth::Bearer,
            created_at: 0,
            paused: false,
            auto: false,
        }
    }

    #[test]
    fn grants_persist_and_names_are_unique() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = new_vault(&dir);
        vault.upsert(login("a")).unwrap();
        vault.add_grant(grant("example", "a")).unwrap();
        assert!(vault.add_grant(grant("example", "a")).is_err());
        assert!(vault.add_grant(grant("other", "missing-item")).is_err());
        let reopened = Vault::open(&path, PW).unwrap();
        assert_eq!(reopened.grant_by_name("example").unwrap().host, "api.example.com");
    }

    #[test]
    fn deleting_a_login_removes_its_agent_access() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = new_vault(&dir);
        vault.upsert(login("a")).unwrap();
        vault.add_grant(grant("example", "a")).unwrap();
        vault.remove("a").unwrap();
        assert!(Vault::open(&path, PW).unwrap().grants().is_empty());
    }

    #[test]
    fn changing_the_master_password_reencrypts_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = new_vault(&dir);
        vault.upsert(login("a")).unwrap();
        assert!(vault.change_password("wrong one", "a brand new pass").is_err());
        assert!(vault.change_password(PW, "short").is_err());
        vault.change_password(PW, "a brand new pass").unwrap();
        assert_eq!(Vault::open(&path, PW).err(), Some(Error::WrongPasswordOrDamaged));
        assert_eq!(Vault::open(&path, "a brand new pass").unwrap().items().len(), 1);
        assert!(vault.verify_password("a brand new pass") && !vault.verify_password(PW));
    }

    #[test]
    fn a_stale_rekey_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = new_vault(&dir);
        let stale = vault.key_check().rekey(PW, "first new password").unwrap();
        vault.change_password(PW, "second new password").unwrap();
        assert!(vault.apply_rekey(stale).is_err());
        assert!(Vault::open(&path, "second new password").is_ok());
    }

    #[test]
    fn backup_opens_with_the_same_password() {
        let dir = tempfile::tempdir().unwrap();
        let (_, mut vault) = new_vault(&dir);
        vault.upsert(login("a")).unwrap();
        let backup = dir.path().join("backup.keyhold");
        vault.export_backup(&backup).unwrap();
        assert_eq!(Vault::open(&backup, PW).unwrap().item("a").unwrap().password, "s3cret-pass");
    }

    #[test]
    fn csv_export_quotes_every_field() {
        let dir = tempfile::tempdir().unwrap();
        let (_, mut vault) = new_vault(&dir);
        let mut item = login("a");
        item.title = "Say \"hi\", ok".into();
        item.notes = "line one\nline two".into();
        vault.upsert(item).unwrap();
        let csv = vault.export_csv();
        let mut lines = csv.lines();
        assert!(lines.next().unwrap().starts_with("folder,favorite,type,name"));
        assert!(csv.contains(",,login,\"Say \"\"hi\"\", ok\",\"line one\nline two\",,0,\"\",\"user@example.com\",\"s3cret-pass\",\"\""), "{}", csv.as_str());
    }

    #[test]
    fn item_sharing_follows_the_login() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = new_vault(&dir);
        vault.upsert(login("a")).unwrap();
        vault.upsert(login("b")).unwrap();
        let gh = || Some(("github", "api.github.com", Auth::Bearer));
        assert_eq!(vault.set_item_sharing("a", gh()).unwrap().as_deref(), Some("github"));
        // Re-saving keeps the same grant; a second GitHub login gets its own name.
        assert_eq!(vault.set_item_sharing("a", gh()).unwrap().as_deref(), Some("github"));
        assert_eq!(vault.set_item_sharing("b", gh()).unwrap().as_deref(), Some("github-2"));
        assert_eq!(vault.grants().len(), 2);
        // A paused grant stays paused when the login is saved again.
        let id = vault.item_sharing("a").unwrap().id.clone();
        vault.set_grant_paused(&id, true).unwrap();
        vault.set_item_sharing("a", gh()).unwrap();
        assert!(vault.item_sharing("a").unwrap().paused);
        // Turning sharing off removes it, and it's saved.
        vault.set_item_sharing("b", None).unwrap();
        assert!(Vault::open(&path, PW).unwrap().item_sharing("b").is_none());
        // Access approved by hand survives the switch being turned off.
        vault.add_grant(grant("by-hand", "a")).unwrap();
        vault.set_item_sharing("a", None).unwrap();
        assert_eq!(vault.item_sharing("a").unwrap().name, "by-hand");
    }

    #[test]
    fn opening_a_missing_vault_says_not_found() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Vault::open(&dir.path().join("nope"), PW).err(), Some(Error::NotFound));
    }
}
