//! Importing logins from another password manager's CSV export.
//!
//! Columns are found by name, so one reader handles Bitwarden, Chrome and Edge, Firefox,
//! 1Password, LastPass and most others. Rows that aren't logins (Bitwarden notes and cards)
//! are counted and left out.

use zeroize::Zeroizing;

use crate::vault::Item;

/// What one CSV export holds.
pub struct Parsed {
    pub items: Vec<Item>,
    /// Rows that aren't logins, or have nothing to save.
    pub skipped: usize,
}

const NOT_CSV: &str = "That file isn't a password export Keyhold can read. Export a CSV from your password manager and pick that.";

/// Header names each field goes by, across the common password managers.
const TITLE: &[&str] = &["name", "title", "account"];
const URL: &[&str] = &["login_uri", "url", "website", "web site", "uri", "login url"];
const USERNAME: &[&str] = &["login_username", "username", "user name", "login name", "login", "user"];
/// Used when the username column is missing or empty for a row (Proton fills only email).
const EMAIL: &[&str] = &["email", "e-mail"];
const PASSWORD: &[&str] = &["login_password", "password"];
const TOTP: &[&str] = &["login_totp", "totp", "otpauth", "otpsecret", "one-time password", "otp"];
const NOTES: &[&str] = &["notes", "note", "extra", "comments"];

pub fn logins_from_csv(text: &str) -> Result<Parsed, String> {
    let rows = parse_csv(text.trim_start_matches('\u{feff}'))?;
    let Some((header, body)) = rows.split_first() else { return Err(NOT_CSV.into()) };
    let header: Vec<String> = header.iter().map(|h| h.trim().to_lowercase()).collect();
    let col = |names: &[&str]| names.iter().find_map(|n| header.iter().position(|h| h == n));
    let password_col = col(PASSWORD).ok_or(NOT_CSV)?;
    let (title, url, username, email, totp, notes) = (col(TITLE), col(URL), col(USERNAME), col(EMAIL), col(TOTP), col(NOTES));
    let kind = header.iter().position(|h| h == "type");

    let mut parsed = Parsed { items: Vec::new(), skipped: 0 };
    for row in body {
        let get = |c: Option<usize>| c.and_then(|c| row.get(c)).map(|s| s.trim().to_string()).unwrap_or_default();
        if kind.is_some_and(|k| row.get(k).is_some_and(|t| !t.trim().is_empty() && !t.trim().eq_ignore_ascii_case("login"))) {
            parsed.skipped += 1;
            continue;
        }
        let mut item = Item {
            id: uuid::Uuid::new_v4().to_string(),
            title: get(title),
            username: Some(get(username)).filter(|u| !u.is_empty()).unwrap_or_else(|| get(email)),
            password: row.get(password_col).map(|s| s.to_string()).unwrap_or_default(),
            url: get(url),
            totp: get(totp),
            notes: get(notes),
            updated_at: crate::now_secs(),
        };
        if item.username.is_empty() && item.password.is_empty() && item.url.is_empty() && item.notes.is_empty() {
            parsed.skipped += 1;
            continue;
        }
        if item.title.is_empty() {
            item.title = host_of(&item.url).unwrap_or_else(|| "Untitled login".into());
        }
        // A 2FA key Keyhold can't read is kept in the notes rather than lost.
        if !item.totp.is_empty() && crate::totp::parse(&item.totp).is_err() {
            let key = std::mem::take(&mut item.totp);
            let sep = if item.notes.is_empty() { "" } else { "\n\n" };
            item.notes = format!("{}{sep}2FA key from the import (Keyhold couldn't read it): {key}", item.notes);
        }
        parsed.items.push(item);
    }
    Ok(parsed)
}

fn host_of(url: &str) -> Option<String> {
    let with_scheme = if url.contains("://") { url.to_string() } else { format!("https://{url}") };
    url::Url::parse(&with_scheme).ok()?.host_str().map(|h| h.trim_start_matches("www.").to_string())
}

/// Same login already saved: same site, username and password.
pub fn same_login(a: &Item, b: &Item) -> bool {
    a.url == b.url && a.username == b.username && a.password == b.password
}

/// RFC 4180 CSV: quoted fields may hold commas, quotes ("") and line breaks; CRLF or LF.
fn parse_csv(text: &str) -> Result<Vec<Vec<Zeroizing<String>>>, String> {
    let mut rows = Vec::new();
    let mut row: Vec<Zeroizing<String>> = Vec::new();
    let mut field = Zeroizing::new(String::new());
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;
    let mut row_has_content = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => in_quotes = false,
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' => {
                in_quotes = true;
                row_has_content = true;
            }
            ',' => {
                row.push(std::mem::replace(&mut field, Zeroizing::new(String::new())));
                row_has_content = true;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => {
                if row_has_content || !field.is_empty() {
                    row.push(std::mem::replace(&mut field, Zeroizing::new(String::new())));
                    rows.push(std::mem::take(&mut row));
                }
                row_has_content = false;
            }
            _ => {
                field.push(c);
                row_has_content = true;
            }
        }
    }
    if in_quotes {
        return Err(NOT_CSV.into());
    }
    if row_has_content || !field.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn titles(p: &Parsed) -> Vec<&str> {
        p.items.iter().map(|i| i.title.as_str()).collect()
    }

    #[test]
    fn csv_handles_quotes_commas_and_line_breaks() {
        let rows = parse_csv("a,\"b,c\",\"say \"\"hi\"\"\"\r\n\"multi\nline\",,x\n\n").unwrap();
        let rows: Vec<Vec<&str>> = rows.iter().map(|r| r.iter().map(|f| f.as_str()).collect()).collect();
        assert_eq!(rows, vec![vec!["a", "b,c", "say \"hi\""], vec!["multi\nline", "", "x"]]);
        assert!(parse_csv("a,\"never closed").is_err());
    }

    #[test]
    fn reads_keyholds_own_bitwarden_export() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
,,login,\"GitHub\",\"line one\nline two\",,0,\"https://github.com\",\"octo\",\"p,w\"\"1\",\"JBSWY3DPEHPK3PXP\"\n\
,,note,\"Secure note\",\"text\",,0,,,,\n";
        let p = logins_from_csv(csv).unwrap();
        assert_eq!(titles(&p), ["GitHub"]);
        assert_eq!(p.skipped, 1);
        let i = &p.items[0];
        assert_eq!((i.url.as_str(), i.username.as_str(), i.password.as_str()), ("https://github.com", "octo", "p,w\"1"));
        assert_eq!(i.totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(i.notes, "line one\nline two");
    }

    #[test]
    fn reads_chrome_firefox_and_1password_exports() {
        let chrome = logins_from_csv("name,url,username,password,note\r\nexample.com,https://example.com/,me,pw,\r\n").unwrap();
        assert_eq!((chrome.items[0].title.as_str(), chrome.items[0].password.as_str()), ("example.com", "pw"));

        // Firefox has no name column: the title comes from the site.
        let firefox = logins_from_csv("\u{feff}\"url\",\"username\",\"password\",\"httpRealm\"\n\"https://www.mozilla.org\",\"fox\",\"pw\",\"\"\n").unwrap();
        assert_eq!((firefox.items[0].title.as_str(), firefox.items[0].username.as_str()), ("mozilla.org", "fox"));

        let onepassword = logins_from_csv("Title,Url,Username,Password,OTPAuth,Notes\nBank,bank.example,me,pw,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP,hi\n").unwrap();
        assert!(onepassword.items[0].totp.starts_with("otpauth://"));
        assert_eq!(onepassword.items[0].notes, "hi");
    }

    #[test]
    fn keeps_an_unreadable_2fa_key_in_the_notes_and_skips_empty_rows() {
        let p = logins_from_csv("name,url,username,password,totp,notes\nSite,site.example,me,pw,not a key,old note\n,,,,,\n").unwrap();
        assert_eq!(p.items.len(), 1);
        assert_eq!(p.skipped, 1);
        assert!(p.items[0].totp.is_empty());
        assert!(p.items[0].notes.starts_with("old note\n\n2FA key from the import"));
        assert!(p.items[0].notes.ends_with("not a key"));
    }

    #[test]
    fn reads_dashlane_proton_and_keepass_columns() {
        let dashlane = logins_from_csv("username,title,password,note,url,category,otpSecret\nme,Site,pw,,site.example,,JBSWY3DPEHPK3PXP\n").unwrap();
        assert_eq!(dashlane.items[0].totp, "JBSWY3DPEHPK3PXP");
        let proton = logins_from_csv("type,name,url,email,username,password,note,totp\nlogin,Mail,mail.example,me@example.com,,pw,,\n").unwrap();
        assert_eq!(proton.items[0].username, "me@example.com");
        let keepass = logins_from_csv("\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"\n\"Bank\",\"me\",\"pw\",\"bank.example\",\"\"\n").unwrap();
        let k = &keepass.items[0];
        assert_eq!((k.title.as_str(), k.username.as_str(), k.url.as_str()), ("Bank", "me", "bank.example"));
    }

    #[test]
    fn refuses_files_without_a_password_column() {
        assert!(logins_from_csv("").is_err());
        assert!(logins_from_csv("just,some,columns\n1,2,3\n").is_err());
    }
}
