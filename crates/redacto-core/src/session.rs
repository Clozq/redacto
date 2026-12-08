//! A session remembers every surrogate it emitted, so one value keeps one surrogate, two values
//! never share one, and (F09) surrogates can be turned back into originals.

use std::collections::HashMap;

use crate::pseudonym::{normalize, Domain, Key, TokenStyle};
use crate::synthetic;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Pseudonym,
    Synthetic,
}

#[derive(Clone)]
struct Origin {
    entity: String,
    normalized: String,
    original: String,
}

/// Surrogate bookkeeping for one conversation, request or batch. Not shared between threads
/// without a lock.
#[derive(Clone)]
pub struct Session {
    key: Key,
    style: TokenStyle,
    forward: HashMap<(Kind, String, String), String>,
    reverse: HashMap<String, Origin>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Session({} surrogates)", self.reverse.len())
    }
}

/// Synthetic values re-roll this many times on a collision before falling back to a token.
const SYNTHETIC_TRIES: u32 = 16;

impl Session {
    pub fn new(key: Key, style: TokenStyle) -> Result<Session, String> {
        style.validate()?;
        Ok(Session {
            key,
            style,
            forward: HashMap::new(),
            reverse: HashMap::new(),
        })
    }

    pub(crate) fn key(&self) -> &Key {
        &self.key
    }

    /// Number of surrogates emitted so far.
    pub fn len(&self) -> usize {
        self.reverse.len()
    }

    pub fn is_empty(&self) -> bool {
        self.reverse.is_empty()
    }

    /// The original text a surrogate stands for, if this session emitted it.
    pub fn original(&self, surrogate: &str) -> Option<&str> {
        self.reverse.get(surrogate).map(|o| o.original.as_str())
    }

    /// Every (surrogate, original) pair emitted so far, in no particular order.
    pub fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.reverse
            .iter()
            .map(|(s, o)| (s.as_str(), o.original.as_str()))
    }

    fn taken_by_other(&self, surrogate: &str, entity: &str, normalized: &str) -> bool {
        self.reverse
            .get(surrogate)
            .is_some_and(|o| o.entity != entity || o.normalized != normalized)
    }

    fn remember(
        &mut self,
        kind: Kind,
        entity: &str,
        normalized: String,
        original: &str,
        surrogate: &str,
    ) {
        self.reverse
            .entry(surrogate.to_string())
            .or_insert_with(|| Origin {
                entity: entity.to_string(),
                normalized: normalized.clone(),
                original: original.to_string(),
            });
        self.forward.insert(
            (kind, entity.to_string(), normalized),
            surrogate.to_string(),
        );
    }

    /// The pseudonym token for `original`; lengthened by 2 hex digits while another value holds it.
    pub fn pseudonym(&mut self, entity: &str, original: &str) -> String {
        let normalized = normalize(entity, original);
        let k = (Kind::Pseudonym, entity.to_string(), normalized.clone());
        if let Some(s) = self.forward.get(&k) {
            return s.clone();
        }
        let digest = self.key.digest(Domain::Pseudonym, entity, &normalized, 0);
        let mut len = self.style.hash_length;
        let mut token = self.style.render(entity, &digest, len);
        while len < 64 && self.taken_by_other(&token, entity, &normalized) {
            len = (len + 2).min(64);
            token = self.style.render(entity, &digest, len);
        }
        self.remember(Kind::Pseudonym, entity, normalized, original, &token);
        token
    }

    /// A format-preserving fake for `original`, or its pseudonym when there is no synthetic form
    /// or every re-roll collides.
    pub fn synthetic(&mut self, entity: &str, original: &str) -> String {
        let normalized = normalize(entity, original);
        let k = (Kind::Synthetic, entity.to_string(), normalized.clone());
        if let Some(s) = self.forward.get(&k) {
            return s.clone();
        }
        for counter in 0..SYNTHETIC_TRIES {
            let digest = self
                .key
                .digest(Domain::Synthetic, entity, &normalized, counter);
            match synthetic::generate(entity, original, &digest) {
                None => break,
                Some(fake) if !self.taken_by_other(&fake, entity, &normalized) => {
                    self.remember(Kind::Synthetic, entity, normalized, original, &fake);
                    return fake;
                }
                Some(_) => {}
            }
        }
        self.pseudonym(entity, original)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(len: usize) -> Session {
        Session::new(
            Key::derive(b"FAKE-test-key"),
            TokenStyle {
                hash_length: len,
                ..TokenStyle::default()
            },
        )
        .expect("valid style")
    }

    #[test]
    fn one_value_one_token_variants_merge() {
        let mut s = session(8);
        let a = s.pseudonym("EMAIL_ADDRESS", "Alice@Example.com");
        assert_eq!(a, s.pseudonym("EMAIL_ADDRESS", "alice@example.com"));
        assert!(a.starts_with("<EMAIL_ADDRESS_") && a.len() == "<EMAIL_ADDRESS_>".len() + 8);
        assert_eq!(s.original(&a), Some("Alice@Example.com"));
    }

    #[test]
    fn forced_collisions_get_distinct_tokens() {
        let mut s = session(4);
        let mut seen: HashMap<String, String> = HashMap::new();
        let mut collided = false;
        for i in 0..2000 {
            let value = format!("user{i}@example.com");
            let token = s.pseudonym("EMAIL_ADDRESS", &value);
            let short = token[..token.len().min("<EMAIL_ADDRESS_".len() + 4)].to_string();
            collided |= token.len() > "<EMAIL_ADDRESS_>".len() + 4;
            if let Some(prev) = seen.insert(token.clone(), value.clone()) {
                panic!("{prev} and {value} share {token}");
            }
            let _ = short;
        }
        assert!(
            collided,
            "2000 values at 16 bits should collide at least once"
        );
    }

    #[test]
    fn debug_shows_no_values() {
        let mut s = session(8);
        s.pseudonym("EMAIL_ADDRESS", "jane@example.com");
        assert_eq!(format!("{s:?}"), "Session(1 surrogates)");
    }
}
