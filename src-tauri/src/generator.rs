//! New random passwords for the login form.

use zeroize::Zeroizing;

pub const MIN_LENGTH: usize = 8;
pub const MAX_LENGTH: usize = 128;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
/// Symbols most sites accept; quotes, backslashes and spaces are left out because some
/// sign-up forms reject or mangle them.
const SYMBOLS: &[u8] = b"!#$%&*+-=?@^_~";

/// A password of `length` characters from the OS random generator, with at least one
/// lowercase letter, uppercase letter and digit (and symbol, when `symbols`), since many
/// sites insist on each.
pub fn generate(length: usize, symbols: bool) -> Result<Zeroizing<String>, String> {
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&length) {
        return Err(format!("Pick a length from {MIN_LENGTH} to {MAX_LENGTH} characters."));
    }
    let mut classes: Vec<&[u8]> = vec![LOWER, UPPER, DIGITS];
    if symbols {
        classes.push(SYMBOLS);
    }
    let alphabet: Vec<u8> = classes.concat();
    // Redrawing until every class shows up keeps each character uniformly random, which
    // forcing one character per class at fixed spots would not.
    loop {
        let mut password = Zeroizing::new(String::with_capacity(length));
        for _ in 0..length {
            password.push(alphabet[uniform(alphabet.len())?] as char);
        }
        if classes.iter().all(|c| password.bytes().any(|b| c.contains(&b))) {
            return Ok(password);
        }
    }
}

/// A uniform index below `n` (n <= 256), by rejection sampling so no value is favoured.
fn uniform(n: usize) -> Result<usize, String> {
    let limit = 256 - (256 % n);
    loop {
        let mut b = [0u8; 1];
        getrandom::fill(&mut b).map_err(|_| "This computer's random number generator isn't available, so Keyhold can't make a password.".to_string())?;
        if (b[0] as usize) < limit {
            return Ok(b[0] as usize % n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_the_length_and_every_class() {
        for _ in 0..200 {
            let p = generate(12, true).unwrap();
            assert_eq!(p.chars().count(), 12);
            for class in [LOWER, UPPER, DIGITS, SYMBOLS] {
                assert!(p.bytes().any(|b| class.contains(&b)), "{} lacks a class", p.as_str());
            }
        }
    }

    #[test]
    fn without_symbols_uses_letters_and_digits_only() {
        for _ in 0..200 {
            let p = generate(20, false).unwrap();
            assert!(p.bytes().all(|b| b.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn refuses_lengths_out_of_range() {
        assert!(generate(MIN_LENGTH - 1, true).is_err());
        assert!(generate(MAX_LENGTH + 1, true).is_err());
        assert!(generate(MIN_LENGTH, true).is_ok());
        assert!(generate(MAX_LENGTH, false).is_ok());
    }

    #[test]
    fn passwords_differ_and_characters_spread_evenly() {
        let a = generate(32, true).unwrap();
        let b = generate(32, true).unwrap();
        assert_ne!(*a, *b);
        // 20,000 draws over 76 characters: each should land near 263 times.
        let alphabet = [LOWER, UPPER, DIGITS, SYMBOLS].concat();
        let mut counts = [0u32; 256];
        for _ in 0..20_000 {
            counts[alphabet[uniform(alphabet.len()).unwrap()] as usize] += 1;
        }
        for &c in &alphabet {
            let n = counts[c as usize];
            assert!((150..400).contains(&n), "{} drawn {n} times", c as char);
        }
    }
}
