//! Keys, value normalization, pseudonym tokens and keyed hashes (D-06).
//!
//! Token = format(entity, first N hex of keyed_hash(key, entity ‖ NUL ‖ normalized value)),
//! where key = derive_key(CONTEXT, caller key bytes). The hash and synthetic operators prefix
//! their input with a domain (`hash ‖ NUL`, `synthetic ‖ NUL`), so their output never shares hex
//! with a pseudonym of the same value. The formula is part of the public contract: the Python
//! tests recompute it with an independent BLAKE3 implementation.

use std::fmt;
use std::net::IpAddr;

/// BLAKE3 key-derivation context for pseudonym keys. Changing it changes every token.
pub const KEY_CONTEXT: &str = "redacto 2026-12 pseudonym key v1";

/// A derived 32-byte pseudonym key. Its `Debug` output never shows the bytes.
#[derive(Clone)]
pub struct Key([u8; 32]);

impl Key {
    /// Derive a key from any caller-supplied secret bytes.
    pub fn derive(secret: &[u8]) -> Key {
        Key(blake3::derive_key(KEY_CONTEXT, secret))
    }

    /// Keyed BLAKE3 of `[domain ‖ NUL ‖] entity ‖ NUL ‖ normalized`, plus an optional retry
    /// counter (synthetic values re-roll with it on a collision; counter 0 adds nothing).
    pub(crate) fn digest(
        &self,
        domain: Domain,
        entity: &str,
        normalized: &str,
        counter: u32,
    ) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(&self.0);
        let prefix = domain.prefix();
        if !prefix.is_empty() {
            h.update(prefix);
            h.update(&[0]);
        }
        h.update(entity.as_bytes());
        h.update(&[0]);
        h.update(normalized.as_bytes());
        if counter > 0 {
            h.update(&[0]);
            h.update(&counter.to_le_bytes());
        }
        *h.finalize().as_bytes()
    }
}

/// Which operator a digest is for; each gets unrelated output for the same value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Domain {
    /// No prefix: pseudonym tokens predate domains and keep their formula.
    Pseudonym,
    Hash,
    Synthetic,
}

impl Domain {
    fn prefix(self) -> &'static [u8] {
        match self {
            Domain::Pseudonym => b"",
            Domain::Hash => b"hash",
            Domain::Synthetic => b"synthetic",
        }
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

/// How pseudonym tokens look: `{entity}` and `{hash}` are filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenStyle {
    pub format: String,
    pub hash_length: usize,
}

impl Default for TokenStyle {
    fn default() -> Self {
        TokenStyle {
            format: "<{entity}_{hash}>".to_string(),
            hash_length: 8,
        }
    }
}

impl TokenStyle {
    pub const MIN_HASH: usize = 4;
    pub const MAX_HASH: usize = 32;

    /// Check the style; the error says what is wrong.
    pub fn validate(&self) -> Result<(), String> {
        if !(Self::MIN_HASH..=Self::MAX_HASH).contains(&self.hash_length) {
            return Err(format!(
                "hash_length must be {}-{}, got {}",
                Self::MIN_HASH,
                Self::MAX_HASH,
                self.hash_length
            ));
        }
        if !self.format.contains("{hash}") {
            return Err("token format must contain {hash}".to_string());
        }
        Ok(())
    }

    pub(crate) fn render(&self, entity: &str, digest: &[u8; 32], hash_length: usize) -> String {
        let n = hash_length.min(64);
        let hex = upper_hex(&digest[..n.div_ceil(2)]);
        let hex = &hex[..n];
        if self.format == "<{entity}_{hash}>" {
            let mut out = String::with_capacity(entity.len() + n + 3);
            out.push('<');
            out.push_str(entity);
            out.push('_');
            out.push_str(hex);
            out.push('>');
            return out;
        }
        self.format
            .replace("{entity}", entity)
            .replace("{hash}", hex)
    }
}

pub(crate) fn upper_hex(bytes: &[u8]) -> String {
    hex(bytes, b"0123456789ABCDEF")
}

pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    hex(bytes, b"0123456789abcdef")
}

fn hex(bytes: &[u8], digits: &[u8; 16]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(digits[usize::from(b >> 4)]));
        out.push(char::from(digits[usize::from(b & 0xF)]));
    }
    out
}

/// The form of a value that pseudonyms and hashes are computed from, so variants of one value
/// (case, separators) map to one surrogate.
pub fn normalize(entity: &str, value: &str) -> String {
    let digits = || {
        value
            .chars()
            .filter(char::is_ascii_digit)
            .collect::<String>()
    };
    match entity {
        "EMAIL_ADDRESS" => value.trim().to_lowercase(),
        "PHONE_NUMBER" => {
            let d = digits();
            if d.len() == 11 && d.starts_with('1') {
                d[1..].to_string()
            } else {
                d
            }
        }
        "CREDIT_CARD" | "US_SSN" => digits(),
        "IBAN_CODE" => value
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_uppercase(),
        "IP_ADDRESS" => value
            .parse::<IpAddr>()
            .map_or_else(|_| value.to_string(), |ip| ip.to_string()),
        "API_KEY" | "JWT" | "PRIVATE_KEY" | "URL_CREDENTIALS" => value.to_string(),
        _ => value
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase(),
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn operator_domains_never_share_output() {
        let k = Key::derive(b"FAKE-domain-test");
        let d = |domain| k.digest(domain, "EMAIL_ADDRESS", "jane@example.com", 0);
        let (p, h, s) = (d(Domain::Pseudonym), d(Domain::Hash), d(Domain::Synthetic));
        assert_ne!(p, h);
        assert_ne!(p, s);
        assert_ne!(h, s);
    }

    #[test]
    fn debug_hides_key_bytes() {
        let k = Key::derive(b"FAKE-secret-key-for-tests");
        assert_eq!(format!("{k:?}"), "Key(<redacted>)");
    }

    #[test]
    fn normalization_merges_variants() {
        assert_eq!(
            normalize("EMAIL_ADDRESS", "Alice@Example.com"),
            "alice@example.com"
        );
        assert_eq!(normalize("PHONE_NUMBER", "+1 212-555-0123"), "2125550123");
        assert_eq!(normalize("PHONE_NUMBER", "(212) 555-0123"), "2125550123");
        assert_eq!(
            normalize("IBAN_CODE", "gb82 west 1234 5698 7654 32"),
            "GB82WEST12345698765432"
        );
        assert_eq!(normalize("IP_ADDRESS", "2001:DB8:0:0::1"), "2001:db8::1");
        assert_eq!(normalize("PERSON", "  Jane   DOE "), "jane doe");
        assert_eq!(
            normalize("API_KEY", "AKIAIOSFODNN7EXAMPLE"),
            "AKIAIOSFODNN7EXAMPLE"
        );
    }

    #[test]
    fn style_validation() {
        assert!(TokenStyle::default().validate().is_ok());
        assert!(TokenStyle {
            hash_length: 3,
            ..TokenStyle::default()
        }
        .validate()
        .is_err());
        assert!(TokenStyle {
            format: "<{entity}>".into(),
            ..TokenStyle::default()
        }
        .validate()
        .is_err());
    }
}
