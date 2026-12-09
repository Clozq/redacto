//! F09: the vault restores what a session redacted, on text and streams, and survives export.

use redacto_core::{
    redact, AnalyzeOptions, Engine, Key, Operators, RestoreState, Session, TokenStyle, VaultError,
};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

const VAULT_KEY: &[u8] = b"FAKE-vault-key-for-tests";

fn golden_texts() -> Vec<String> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("tests/golden exists")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    let mut texts = Vec::new();
    for path in files {
        for line in fs::read_to_string(&path).expect("readable").lines() {
            if line.trim().is_empty() {
                continue;
            }
            let case: serde_json::Value = serde_json::from_str(line).expect("golden json");
            if let Some(t) = case["input"]["text"].as_str() {
                texts.push(t.to_string());
            }
        }
    }
    texts
}

fn session(style: TokenStyle) -> Session {
    Session::new(Key::derive(b"FAKE-vault-test"), style).expect("style")
}

fn pseudonyms() -> Operators {
    Operators::from_json(&serde_json::json!({"DEFAULT": {"type": "pseudonym"}})).expect("ops")
}

/// Redact `text` with pseudonyms; returns the redacted text and what restore must give: the
/// input with each value spelled as the first variant the session saw (variants share a token).
fn redact_and_expect(engine: &Engine, s: &mut Session, text: &str) -> (String, String) {
    let found = engine
        .analyzer
        .analyze(text.as_bytes(), &AnalyzeOptions::default());
    let red = redact(text, &found, &pseudonyms(), s);
    let mut want = String::new();
    let mut at = 0;
    for (f, item) in found.iter().zip(&red.items) {
        want.push_str(&text[at..f.start]);
        want.push_str(
            s.original(&item.text)
                .expect("emitted token is in the vault"),
        );
        at = f.end;
    }
    want.push_str(&text[at..]);
    (red.text, want)
}

#[test]
fn every_golden_text_round_trips() {
    let engine = Engine::builtin();
    let mut exact = 0;
    let texts = golden_texts();
    for style in [
        TokenStyle::default(),
        TokenStyle {
            format: "{hash}".to_string(),
            hash_length: 4,
        },
    ] {
        for text in &texts {
            let mut s = session(style.clone());
            let (red, want) = redact_and_expect(&engine, &mut s, text);
            assert_eq!(s.restore(&red), want);
            exact += usize::from(want == *text);
        }
    }
    // Variants of one value (Jane@ / jane@) share a token and restore to the first spelling.
    assert!(
        exact > texts.len() / 2,
        "{exact} of {} exact",
        texts.len() * 2
    );
}

#[test]
fn streamed_restore_matches_whole_text_at_every_split() {
    let engine = Engine::builtin();
    let mut s = session(TokenStyle::default());
    let text = "Mail jane@example.com or call +1 212-555-0123; card 4111 1111 1111 1111. Ünï";
    let (red, want) = redact_and_expect(&engine, &mut s, &format!("{text} {text}"));
    assert_eq!(s.restore(&red), want);
    let bytes = red.as_bytes();
    for size in [1, 2, 3, 5, 8, 13, 64, bytes.len()] {
        let mut st = RestoreState::new();
        let mut out = Vec::new();
        for piece in bytes.chunks(size) {
            out.extend(st.feed(&mut s, piece));
        }
        out.extend(st.finish(&mut s));
        assert_eq!(String::from_utf8(out).expect("utf-8"), want, "chunk {size}");
    }
    // Two pieces, split at every byte (character boundaries for str input).
    for cut in (1..bytes.len()).filter(|&i| red.is_char_boundary(i)) {
        let mut st = RestoreState::new();
        let mut out = st.feed(&mut s, &bytes[..cut]);
        out.extend(st.feed(&mut s, &bytes[cut..]));
        out.extend(st.finish(&mut s));
        assert_eq!(String::from_utf8(out).expect("utf-8"), want, "cut {cut}");
    }
}

#[test]
fn bad_blobs_fail_whole_and_change_nothing() {
    let mut s = session(TokenStyle::default());
    let token = s.pseudonym("EMAIL_ADDRESS", "jane@example.com");
    let blob = s.export_vault(VAULT_KEY).expect("export");
    let mut fresh = session(TokenStyle::default());
    let mut flipped = blob.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    let mut header = blob.clone();
    header[3] = 2;
    let cases: [(&[u8], &[u8]); 5] = [
        (&blob, b"FAKE-wrong-key-for-tests"),
        (&flipped, VAULT_KEY),
        (&header, VAULT_KEY),
        (&blob[..blob.len() / 2], VAULT_KEY),
        (b"not a vault at all, just bytes", VAULT_KEY),
    ];
    for (bad, key) in cases {
        assert_eq!(fresh.import_vault(bad, key), Err(VaultError::Unreadable));
        assert!(fresh.is_empty());
        assert_eq!(fresh.restore(&token), token);
    }
    assert_eq!(
        fresh.import_vault(&blob, b"short"),
        Err(VaultError::ShortKey)
    );
}

/// Two values whose 4-hex tokens collide under the test key (found, not hard-coded).
fn colliding_pair() -> (String, String, String) {
    let style = TokenStyle {
        format: "{hash}".to_string(),
        hash_length: 4,
    };
    let mut first: HashMap<String, String> = HashMap::new();
    for i in 0..5000 {
        let value = format!("user{i}@example.com");
        let token = session(style.clone()).pseudonym("EMAIL_ADDRESS", &value);
        if let Some(other) = first.insert(token.clone(), value.clone()) {
            return (other, value, token);
        }
    }
    panic!("no 16-bit collision in 5000 values");
}

fn short() -> TokenStyle {
    TokenStyle {
        format: "{hash}".to_string(),
        hash_length: 4,
    }
}

#[test]
fn a_blob_whose_token_stands_for_another_value_is_refused_whole() {
    let (a, b, token) = colliding_pair();
    let mut theirs = session(short());
    assert_eq!(theirs.pseudonym("EMAIL_ADDRESS", &b), token);
    theirs.pseudonym("PERSON", "Zed Quill");
    let blob = theirs.export_vault(VAULT_KEY).expect("export");
    let mut mine = session(short());
    assert_eq!(mine.pseudonym("EMAIL_ADDRESS", &a), token);
    let before = mine.len();
    assert_eq!(
        mine.import_vault(&blob, VAULT_KEY),
        Err(VaultError::Conflict)
    );
    assert_eq!(
        mine.len(),
        before,
        "nothing added, not even the entry that fits"
    );
    assert_eq!(mine.restore(&token), a);
}

#[test]
fn tokens_that_are_prefixes_of_each_other_restore_longest_first_in_streams() {
    let (a, b, token) = colliding_pair();
    let mut s = session(short());
    let ta = s.pseudonym("EMAIL_ADDRESS", &a);
    let tb = s.pseudonym("EMAIL_ADDRESS", &b);
    assert!(ta == token && tb.starts_with(&ta) && tb.len() > ta.len());
    let reply = format!("{tb} {ta}{tb}{ta} {ta}x");
    let want = format!("{b} {a}{b}{a} {a}x");
    assert_eq!(s.restore(&reply), want);
    let bytes = reply.as_bytes();
    for size in 1..=bytes.len() {
        let mut st = RestoreState::new();
        let mut out = Vec::new();
        for piece in bytes.chunks(size) {
            out.extend(st.feed(&mut s, piece));
        }
        out.extend(st.finish(&mut s));
        assert_eq!(String::from_utf8(out).expect("utf-8"), want, "chunk {size}");
    }
}

#[test]
fn forget_and_ttl_leave_tokens_in_place() {
    let mut s = session(TokenStyle::default());
    let token = s.pseudonym("EMAIL_ADDRESS", "jane@example.com");
    let reply = format!("Write to {token}.");
    assert_eq!(s.restore(&reply), "Write to jane@example.com.");
    s.forget();
    assert!(s.is_empty());
    assert_eq!(s.restore(&reply), reply);
    assert_eq!(s.pseudonym("EMAIL_ADDRESS", "jane@example.com"), token);
    s.set_ttl(Some(Duration::from_secs(60)));
    s.forget();
    s.pseudonym("EMAIL_ADDRESS", "jane@example.com");
    s.backdate(Duration::from_secs(59));
    assert_eq!(s.restore(&reply), "Write to jane@example.com.");
    s.backdate(Duration::from_secs(2));
    assert_eq!(s.restore(&reply), reply);
    // An import after the TTL ran out starts a fresh vault: the next restore keeps it.
    let blob = {
        let mut other = session(TokenStyle::default());
        other.pseudonym("EMAIL_ADDRESS", "jane@example.com");
        other.export_vault(VAULT_KEY).expect("export")
    };
    s.pseudonym("PERSON", "Zed Quill");
    s.backdate(Duration::from_secs(61));
    assert_eq!(s.import_vault(&blob, VAULT_KEY), Ok(1));
    assert_eq!(s.len(), 1, "the expired entry is gone");
    assert_eq!(s.restore(&reply), "Write to jane@example.com.");
    assert!(s.export_vault(VAULT_KEY).is_ok());
    let empty = session(TokenStyle::default())
        .export_vault(VAULT_KEY)
        .expect("export");
    let mut fresh = session(TokenStyle::default());
    assert_eq!(fresh.import_vault(&empty, VAULT_KEY), Ok(0));
}

#[test]
fn export_import_restores_in_a_fresh_session_with_fresh_nonces() {
    let engine = Engine::builtin();
    let mut s = session(TokenStyle::default());
    let text = "Ask jane@example.com about IBAN GB82WEST12345698765432 and 203.0.113.9";
    let (red, want) = redact_and_expect(&engine, &mut s, text);
    let a = s.export_vault(VAULT_KEY).expect("export");
    let b = s.export_vault(VAULT_KEY).expect("export");
    assert_ne!(a, b, "a random nonce per export");
    let mut fresh = session(TokenStyle::default());
    assert_eq!(fresh.import_vault(&a, VAULT_KEY), Ok(s.len()));
    assert_eq!(fresh.import_vault(&b, VAULT_KEY), Ok(0));
    assert_eq!(fresh.restore(&red), want);
    assert!(!format!("{fresh:?}").contains("jane"));
    // Synthetic values are never restored, so their originals stay out of the blob.
    let mut syn = session(TokenStyle::default());
    syn.synthetic("EMAIL_ADDRESS", "ann@example.com");
    let blob = syn.export_vault(VAULT_KEY).expect("export");
    assert_eq!(
        session(TokenStyle::default()).import_vault(&blob, VAULT_KEY),
        Ok(0)
    );
    for secret in ["jane@example.com", "GB82WEST12345698765432"] {
        assert!(!a.windows(secret.len()).any(|w| w == secret.as_bytes()));
    }
}
