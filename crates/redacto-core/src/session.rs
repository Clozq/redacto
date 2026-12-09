//! A session remembers every surrogate it emitted, so one value keeps one surrogate, two values
//! never share one, and its pseudonym tokens can be turned back into originals (the vault).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aho_corasick::{AhoCorasick, MatchKind};
use zeroize::Zeroize;

use crate::pseudonym::{normalize, Domain, Key, TokenStyle};
use crate::synthetic;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    Pseudonym,
    Synthetic,
}

#[derive(Clone)]
pub(crate) struct Origin {
    pub(crate) kind: Kind,
    pub(crate) entity: String,
    pub(crate) normalized: String,
    pub(crate) original: String,
}

/// Finds this session's pseudonym tokens in text: leftmost, longest first.
pub(crate) struct Restorer {
    pub(crate) finder: AhoCorasick,
    pub(crate) tokens: Vec<String>,
    pub(crate) longest: usize,
}

/// Surrogate bookkeeping for one conversation, request or batch. Not shared between threads
/// without a lock.
#[derive(Clone)]
pub struct Session {
    key: Key,
    style: TokenStyle,
    forward: HashMap<(Kind, String, String), String>,
    reverse: HashMap<String, Origin>,
    restorer: Option<Arc<Restorer>>,
    ttl: Option<Duration>,
    since: Option<Instant>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Session({} surrogates)", self.reverse.len())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.wipe();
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
            restorer: None,
            ttl: None,
            since: None,
        })
    }

    /// Wipe the vault this long after its first entry since the last wipe (None: never).
    pub fn set_ttl(&mut self, ttl: Option<Duration>) {
        self.ttl = ttl;
    }

    /// Wipe every surrogate and original (zeroed in memory). Tokens restored later stay as they
    /// are; new pseudonyms are the same as before, since they come from the key.
    pub fn forget(&mut self) {
        self.wipe();
    }

    fn wipe(&mut self) {
        for (_, mut origin) in self.reverse.drain() {
            origin.normalized.zeroize();
            origin.original.zeroize();
        }
        for ((_, _, mut normalized), _) in self.forward.drain() {
            normalized.zeroize();
        }
        self.restorer = None;
        self.since = None;
    }

    /// Forget everything if the TTL has run out by now.
    pub(crate) fn expire(&mut self) {
        if self.ttl.is_some() {
            self.expire_at(Instant::now());
        }
    }

    /// Test hook: make the vault's first entry `by` older, as if that much time had passed.
    #[doc(hidden)]
    pub fn backdate(&mut self, by: Duration) {
        self.since = self.since.map(|t| t.checked_sub(by).unwrap_or(t));
    }

    /// Forget everything if the TTL has run out by `now` (tests pass a later instant instead of
    /// sleeping). Every call that reads or adds entries checks this first.
    pub fn expire_at(&mut self, now: Instant) {
        if let (Some(ttl), Some(since)) = (self.ttl, self.since) {
            if now.saturating_duration_since(since) >= ttl {
                self.wipe();
            }
        }
    }

    /// Replace every pseudonym token this session emitted with its original; anything else,
    /// including tokens it never emitted, stays as it is.
    pub fn restore(&mut self, text: &str) -> String {
        let out = self.restore_bytes(text.as_bytes(), text.len()).0;
        String::from_utf8(out).expect("tokens and originals are whole UTF-8 strings")
    }

    /// Restore `hay` from its start through every token that starts before `cut`; returns the
    /// output and how many input bytes it covers (`cut`, or the end of a token crossing it).
    pub(crate) fn restore_bytes(&mut self, hay: &[u8], cut: usize) -> (Vec<u8>, usize) {
        let mut out = Vec::with_capacity(hay.len());
        let Some(restorer) = self.restorer() else {
            out.extend_from_slice(&hay[..cut]);
            return (out, cut);
        };
        let mut done = 0;
        for m in restorer.finder.find_iter(hay) {
            if m.start() >= cut {
                break;
            }
            out.extend_from_slice(&hay[done..m.start()]);
            let token = &restorer.tokens[m.pattern().as_usize()];
            let original = &self.reverse[token.as_str()].original;
            out.extend_from_slice(original.as_bytes());
            done = m.end();
        }
        let end = done.max(cut);
        out.extend_from_slice(&hay[done..end]);
        (out, end)
    }

    /// The token finder, built when first needed after the vault changes; None when empty.
    pub(crate) fn restorer(&mut self) -> Option<Arc<Restorer>> {
        self.expire();
        if self.restorer.is_none() {
            let tokens: Vec<String> = self
                .reverse
                .iter()
                .filter(|(_, o)| o.kind == Kind::Pseudonym)
                .map(|(t, _)| t.clone())
                .collect();
            if tokens.is_empty() {
                return None;
            }
            let finder = AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&tokens)
                .expect("a few thousand literal tokens always build");
            let longest = tokens.iter().map(String::len).max().unwrap_or(0);
            self.restorer = Some(Arc::new(Restorer {
                finder,
                tokens,
                longest,
            }));
        }
        self.restorer.clone()
    }

    /// Every vault entry, for export.
    pub(crate) fn entries(&mut self) -> impl Iterator<Item = (&str, &Origin)> {
        self.expire();
        self.reverse.iter().map(|(t, o)| (t.as_str(), o))
    }

    /// Whether `origin` can take `token` (free, or already its own).
    pub(crate) fn fits(&self, token: &str, origin: &Origin) -> bool {
        self.reverse.get(token).is_none_or(|o| {
            o.kind == origin.kind && o.entity == origin.entity && o.normalized == origin.normalized
        })
    }

    /// Add an imported entry the caller checked with `fits`; true when it was new.
    pub(crate) fn insert(&mut self, token: &str, mut origin: Origin) -> bool {
        if self.reverse.contains_key(token) {
            origin.normalized.zeroize();
            origin.original.zeroize();
            return false;
        }
        self.forward
            .entry((
                origin.kind,
                origin.entity.clone(),
                origin.normalized.clone(),
            ))
            .or_insert_with(|| token.to_string());
        self.reverse.insert(token.to_string(), origin);
        self.restorer = None;
        self.since.get_or_insert_with(Instant::now);
        true
    }

    pub(crate) fn key(&self) -> &Key {
        &self.key
    }

    /// Number of surrogates held (the caller checks the TTL first with `expire_at` if it wants
    /// an up-to-date count).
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

    fn remember(&mut self, k: (Kind, String, String), original: &str, surrogate: &str) {
        self.restorer = None;
        self.since.get_or_insert_with(Instant::now);
        if !self.reverse.contains_key(surrogate) {
            self.reverse.insert(
                surrogate.to_string(),
                Origin {
                    kind: k.0,
                    entity: k.1.clone(),
                    normalized: k.2.clone(),
                    original: original.to_string(),
                },
            );
        }
        self.forward.insert(k, surrogate.to_string());
    }

    /// The pseudonym token for `original`; lengthened by 2 hex digits while another value holds it.
    pub fn pseudonym(&mut self, entity: &str, original: &str) -> String {
        self.expire();
        let k = (
            Kind::Pseudonym,
            entity.to_string(),
            normalize(entity, original),
        );
        if let Some(s) = self.forward.get(&k) {
            return s.clone();
        }
        let digest = self.key.digest(Domain::Pseudonym, entity, &k.2, 0);
        self.new_pseudonym(k, original, &digest)
    }

    /// `pseudonym` with the key-only work (normalized value and its digest) done by the caller.
    pub(crate) fn pseudonym_prepared(
        &mut self,
        entity: &str,
        original: &str,
        normalized: String,
        digest: &[u8; 32],
    ) -> String {
        self.expire();
        let k = (Kind::Pseudonym, entity.to_string(), normalized);
        if let Some(s) = self.forward.get(&k) {
            return s.clone();
        }
        self.new_pseudonym(k, original, digest)
    }

    fn new_pseudonym(
        &mut self,
        k: (Kind, String, String),
        original: &str,
        digest: &[u8; 32],
    ) -> String {
        let mut len = self.style.hash_length;
        let mut token = self.style.render(&k.1, digest, len);
        while len < 64 && self.taken_by_other(&token, &k.1, &k.2) {
            len = (len + 2).min(64);
            token = self.style.render(&k.1, digest, len);
        }
        self.remember(k, original, &token);
        token
    }

    /// A format-preserving fake for `original`, or its pseudonym when there is no synthetic form
    /// or every re-roll collides.
    pub fn synthetic(&mut self, entity: &str, original: &str) -> String {
        self.expire();
        let k = (
            Kind::Synthetic,
            entity.to_string(),
            normalize(entity, original),
        );
        if let Some(s) = self.forward.get(&k) {
            return s.clone();
        }
        for counter in 0..SYNTHETIC_TRIES {
            let digest = self.key.digest(Domain::Synthetic, entity, &k.2, counter);
            match synthetic::generate(entity, original, &digest) {
                None => break,
                Some(fake) if !self.taken_by_other(&fake, entity, &k.2) => {
                    self.remember(k, original, &fake);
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
