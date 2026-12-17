//! 2FA codes (TOTP, RFC 6238) from an otpauth:// link or a bare base32 setup key.

use serde::Serialize;
use totp_rs::{Builder, Secret, Totp};
use zeroize::Zeroizing;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Code {
    pub code: String,
    /// Seconds until this code changes.
    pub remaining: u64,
    pub period: u64,
}

const INVALID: &str = "That 2FA key isn't valid. Paste the setup key or the otpauth:// link.";

/// Parses what the user pasted. Many sites still issue 80-bit keys, below the RFC's 128-bit
/// recommendation, so key length is checked loosely and the rest strictly.
pub fn parse(input: &str) -> Result<Totp, String> {
    let s = input.trim();
    let totp = if s.get(..10).is_some_and(|p| p.eq_ignore_ascii_case("otpauth://")) {
        let url = Zeroizing::new(normalize_url_secret(s));
        Totp::from_url_unchecked(url.as_str()).map_err(|_| INVALID.to_string())?
    } else {
        let cleaned = Zeroizing::new(clean_base32(s));
        let secret = Secret::try_from_base32(cleaned.as_str()).map_err(|_| INVALID.to_string())?;
        Builder::new().with_secret(secret).build_noncompliant()
    };
    if !(6..=8).contains(&totp.digits()) || !(1..=300).contains(&totp.step()) {
        return Err(INVALID.into());
    }
    if totp.secret().as_ref().len() < 10 {
        return Err(INVALID.into());
    }
    Ok(totp)
}

/// Setup keys are shown in groups, lowercase or padded; base32 decoding wants none of that.
fn clean_base32(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Applies `clean_base32` to the `secret=` value of an otpauth link, leaving the rest alone.
fn normalize_url_secret(url: &str) -> String {
    let Some((base, query)) = url.split_once('?') else { return url.to_string() };
    let params: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) if k.eq_ignore_ascii_case("secret") => {
                let v = v.replace("%3D", "").replace("%3d", "").replace("%20", "");
                format!("secret={}", clean_base32(&v))
            }
            _ => pair.to_string(),
        })
        .collect();
    format!("{base}?{}", params.join("&"))
}

pub fn code_at(input: &str, unix_time: u64) -> Result<Code, String> {
    let totp = parse(input)?;
    let period = totp.step();
    Ok(Code {
        code: totp.generate(unix_time).to_string(),
        remaining: period - unix_time % period,
        period,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B, SHA-1, secret "12345678901234567890".
    const RFC_URL: &str = "otpauth://totp/Test:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8";

    #[test]
    fn matches_rfc_6238_test_vectors() {
        assert_eq!(code_at(RFC_URL, 59).unwrap().code, "94287082");
        assert_eq!(code_at(RFC_URL, 1111111109).unwrap().code, "07081804");
        assert_eq!(code_at(RFC_URL, 1234567890).unwrap().code, "89005924");
        assert_eq!(code_at(RFC_URL, 2000000000).unwrap().code, "69279037");
    }

    #[test]
    fn accepts_a_bare_key_with_spaces_and_lowercase() {
        let code = code_at("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 59).unwrap();
        // Same secret as the RFC vector, default 6 digits: last 6 of 94287082.
        assert_eq!(code.code, "287082");
        assert_eq!(code.period, 30);
        assert_eq!(code.remaining, 1);
    }

    #[test]
    fn accepts_short_80_bit_keys() {
        assert!(parse("JBSWY3DPEHPK3PXP").is_ok());
    }

    #[test]
    fn accepts_lowercase_padded_secret_in_a_link() {
        let url = "otpauth://totp/Test:alice?secret=gezdgnbvgy3tqojqgezdgnbvgy3tqojq%3D%3D&digits=8";
        assert_eq!(code_at(url, 59).unwrap().code, "94287082");
    }

    #[test]
    fn multibyte_input_is_rejected_without_panicking() {
        assert!(parse("otpauth:/é-and-more-text").is_err());
        assert!(parse("ééééééééééé").is_err());
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse("not a key!").is_err());
        assert!(parse("").is_err());
        assert!(parse("ABC").is_err());
        assert!(parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=10").is_err());
    }
}
