//! Keyed MACs and constant-time comparisons.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

pub const MAX_SECRET_BYTES: usize = 512;

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Compares against every expected MAC without short-circuiting.
pub fn any_mac_matches(candidate: &[u8; 32], expected: impl Iterator<Item = [u8; 32]>) -> bool {
    expected
        .fold(Choice::from(0), |found, mac| found | candidate.ct_eq(&mac))
        .into()
}

/// Compares against every token through fixed-size buffers, hiding token lengths.
pub fn any_token_matches(candidate: &str, tokens: &[String]) -> bool {
    let candidate = fixed(candidate);
    tokens
        .iter()
        .fold(Choice::from(0), |found, token| {
            found | candidate.ct_eq(&fixed(token))
        })
        .into()
}

/// Zero padding is unambiguous because tokens never contain NUL. Callers bound the length first.
fn fixed(token: &str) -> [u8; MAX_SECRET_BYTES] {
    let mut buffer = [0; MAX_SECRET_BYTES];
    buffer[..token.len()].copy_from_slice(token.as_bytes());
    buffer
}

/// `1..=512` visible ASCII excluding `,`.
pub fn is_token(s: &str) -> bool {
    is_visible(s, 1, MAX_SECRET_BYTES) && !s.contains(',')
}

/// `min..=max` bytes, all within `0x21..=0x7E`.
pub fn is_visible(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc4231_case_2() {
        assert_eq!(
            hex(&hmac_sha256(
                b"Jefe",
                &[b"what do ya want ", b"for nothing?"]
            )),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn every_key_is_considered() {
        let tokens = ["old".to_string(), "new".to_string()];
        for (candidate, ok) in [("old", true), ("new", true), ("ne", false), ("news", false)] {
            assert_eq!(any_token_matches(candidate, &tokens), ok, "{candidate}");
        }
        let macs = [[1; 32], [2; 32]];
        for (candidate, ok) in [([1; 32], true), ([2; 32], true), ([3; 32], false)] {
            assert_eq!(any_mac_matches(&candidate, macs.into_iter()), ok);
        }
    }

    #[test]
    fn token_grammar() {
        for (token, ok) in [
            ("a", true),
            ("a".repeat(512).as_str(), true),
            ("", false),
            ("a".repeat(513).as_str(), false),
            ("a,b", false),
            ("a b", false),
            ("é", false),
        ] {
            assert_eq!(is_token(token), ok);
        }
    }
}
