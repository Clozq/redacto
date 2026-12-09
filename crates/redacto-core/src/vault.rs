//! The vault blob: a session's surrogates and originals, encrypted for storage elsewhere.
//!
//! Layout: `RDV` + version byte (also the AEAD's associated data), a 24-byte random nonce, then
//! XChaCha20-Poly1305 over a JSON array of `[kind, entity, normalized, original, token]`. The
//! cipher key is BLAKE3 `derive_key` of the caller's key, which must be at least 16 bytes.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

use crate::session::{Kind, Origin, Session};

const MAGIC: &[u8; 4] = b"RDV\x01";
const NONCE: usize = 24;
const CONTEXT: &str = "redacto 2026-12 vault blob v1";
/// Shortest caller key accepted.
pub const VAULT_MIN_KEY: usize = 16;

/// Why a blob could not be made or read. Messages never name a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    ShortKey,
    Unreadable,
    Conflict,
    NoRandom,
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            VaultError::ShortKey => "vault key must be at least 16 bytes",
            VaultError::Unreadable => {
                "vault blob could not be opened: wrong key, or the data is damaged or not a redacto vault"
            }
            VaultError::Conflict => {
                "vault blob conflicts with this session: one of its tokens already stands for another value"
            }
            VaultError::NoRandom => "the operating system gave no random bytes for the vault nonce",
        })
    }
}

impl std::error::Error for VaultError {}

fn cipher(key: &[u8]) -> Result<XChaCha20Poly1305, VaultError> {
    if key.len() < VAULT_MIN_KEY {
        return Err(VaultError::ShortKey);
    }
    let derived = Zeroizing::new(blake3::derive_key(CONTEXT, key));
    Ok(XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(
        &derived[..],
    )))
}

type Row = (String, String, String, String, String);

impl Session {
    /// The vault, encrypted under `key`.
    pub fn export_vault(&mut self, key: &[u8]) -> Result<Vec<u8>, VaultError> {
        let cipher = cipher(key)?;
        // Only pseudonyms: restore never turns synthetic values back, so their originals stay out.
        let rows: Vec<(&str, &str, &str, &str, &str)> = self
            .entries()
            .filter(|(_, o)| o.kind == Kind::Pseudonym)
            .map(|(token, o)| {
                (
                    "p",
                    o.entity.as_str(),
                    o.normalized.as_str(),
                    o.original.as_str(),
                    token,
                )
            })
            .collect();
        let plain = Zeroizing::new(serde_json::to_vec(&rows).expect("strings always serialize"));
        let mut nonce = [0u8; NONCE];
        getrandom::getrandom(&mut nonce).map_err(|_| VaultError::NoRandom)?;
        let sealed = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: MAGIC,
                },
            )
            .map_err(|_| VaultError::Unreadable)?;
        let mut blob = Vec::with_capacity(MAGIC.len() + NONCE + sealed.len());
        blob.extend_from_slice(MAGIC);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&sealed);
        Ok(blob)
    }

    /// Add a blob's entries; returns how many were new. On any error nothing is added.
    pub fn import_vault(&mut self, blob: &[u8], key: &[u8]) -> Result<usize, VaultError> {
        self.expire();
        let cipher = cipher(key)?;
        if blob.len() < MAGIC.len() + NONCE || &blob[..MAGIC.len()] != MAGIC {
            return Err(VaultError::Unreadable);
        }
        let (nonce, sealed) = blob[MAGIC.len()..].split_at(NONCE);
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: sealed,
                        aad: MAGIC,
                    },
                )
                .map_err(|_| VaultError::Unreadable)?,
        );
        let mut rows: Vec<Row> =
            serde_json::from_slice(&plain).map_err(|_| VaultError::Unreadable)?;
        let parsed = parse(&rows);
        for row in &mut rows {
            row.2.zeroize();
            row.3.zeroize();
        }
        let mut entries = parsed?;
        let result = if entries.iter().any(|(t, o)| !self.fits(t, o)) {
            Err(VaultError::Conflict)
        } else {
            let mut added = 0;
            for (token, origin) in entries.drain(..) {
                added += usize::from(self.insert(&token, origin));
            }
            Ok(added)
        };
        for (_, origin) in &mut entries {
            origin.normalized.zeroize();
            origin.original.zeroize();
        }
        result
    }
}

fn parse(rows: &[Row]) -> Result<Vec<(String, Origin)>, VaultError> {
    let mut out: Vec<(String, Origin)> = Vec::with_capacity(rows.len());
    for (kind, entity, normalized, original, token) in rows {
        let kind = match kind.as_str() {
            "p" => Kind::Pseudonym,
            "s" => Kind::Synthetic,
            _ => return Err(VaultError::Unreadable),
        };
        if token.is_empty() || entity.is_empty() {
            return Err(VaultError::Unreadable);
        }
        out.push((
            token.clone(),
            Origin {
                kind,
                entity: entity.clone(),
                normalized: normalized.clone(),
                original: original.clone(),
            },
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Key, TokenStyle};

    fn session() -> Session {
        Session::new(Key::derive(b"FAKE-k"), TokenStyle::default()).expect("style")
    }

    #[test]
    fn short_keys_and_garbage_are_refused() {
        let mut s = session();
        assert_eq!(s.export_vault(b"short"), Err(VaultError::ShortKey));
        assert_eq!(
            s.import_vault(b"RDV\x01", b"FAKE-vault-key-0123"),
            Err(VaultError::Unreadable)
        );
        assert!(!VaultError::Unreadable.to_string().is_empty());
    }
}
