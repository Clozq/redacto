//! F08 T1/T4: streaming gives exactly the one-shot output for every chunk size from 1 to 64.

use redacto_core::{
    redact, AnalyzeOptions, Engine, Key, Operators, Session, StreamContext, StreamOptions,
    StreamState, TokenStyle,
};
use std::fs;
use std::path::PathBuf;

/// Every golden input text, joined by newlines (and the whole thing twice, so values repeat and
/// sessions reuse surrogates).
fn corpus() -> String {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("tests/golden exists")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    let mut texts = Vec::new();
    for path in files {
        let text = fs::read_to_string(&path).expect("readable golden file");
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let case: serde_json::Value = serde_json::from_str(line).expect("golden json");
            if let Some(t) = case["input"]["text"].as_str() {
                texts.push(t.to_string());
            }
        }
    }
    assert!(texts.len() > 50, "too few golden texts: {}", texts.len());
    let one = texts.join("\n");
    format!("{one}\n{one}")
}

fn session() -> Session {
    Session::new(Key::derive(b"stream-test"), TokenStyle::default()).expect("style")
}

fn one_shot(engine: &Engine, ops: &Operators, text: &str) -> String {
    one_shot_with(engine, ops, text, &AnalyzeOptions::default())
}

fn one_shot_with(engine: &Engine, ops: &Operators, text: &str, options: &AnalyzeOptions) -> String {
    let found = engine.analyzer.analyze(text.as_bytes(), options);
    redact(text, &found, ops, &mut session()).text
}

fn streamed(
    engine: &Engine,
    ops: &Operators,
    text: &str,
    chunk: usize,
    opts: &StreamOptions,
) -> String {
    streamed_with(engine, ops, text, chunk, opts, &AnalyzeOptions::default())
}

fn streamed_with(
    engine: &Engine,
    ops: &Operators,
    text: &str,
    chunk: usize,
    opts: &StreamOptions,
    options: &AnalyzeOptions,
) -> String {
    let cx = StreamContext {
        analyzer: &engine.analyzer,
        options,
        operators: ops,
    };
    let mut s = session();
    let mut state = StreamState::new(opts.clone());
    let mut out = Vec::new();
    for piece in text.as_bytes().chunks(chunk) {
        out.extend(state.feed(&cx, &mut s, piece));
    }
    out.extend(state.finish(&cx, &mut s));
    String::from_utf8(out).expect("utf-8")
}

/// The tightest tail that still keeps every match in the corpus whole: cuts happen constantly.
fn tight(engine: &Engine, text: &str) -> StreamOptions {
    let longest = engine
        .analyzer
        .analyze(text.as_bytes(), &AnalyzeOptions::default())
        .iter()
        .map(|f| f.end - f.start)
        .max()
        .unwrap_or(1);
    StreamOptions {
        max_match: longest + 16,
        line_mode: false,
        batch: 1,
    }
}

#[test]
fn every_chunk_size_matches_one_shot() {
    let engine = Engine::builtin();
    let text = corpus();
    let opts = tight(&engine, &text);
    for ops in [
        Operators::default(),
        Operators::from_json(&serde_json::json!({"DEFAULT": {"type": "pseudonym"}})).expect("ops"),
        Operators::from_json(&serde_json::json!({"DEFAULT": {"type": "synthetic"}})).expect("ops"),
    ] {
        let want = one_shot(&engine, &ops, &text);
        assert_ne!(want, text, "the corpus has values to redact");
        for chunk in 1..=64 {
            let got = streamed(&engine, &ops, &text, chunk, &opts);
            if got != want {
                let at = got
                    .bytes()
                    .zip(want.bytes())
                    .take_while(|(a, b)| a == b)
                    .count();
                let lo = at.saturating_sub(80);
                panic!(
                    "chunk {chunk}: differs at byte {at}\n got: {:?}\nwant: {:?}",
                    &got[lo..(at + 80).min(got.len())],
                    &want[lo..(at + 80).min(want.len())]
                );
            }
        }
    }
}

/// Line mode cuts after newlines with no tail: identical to one-shot while no value spans a
/// line break; a private key block split between batches is missed, as documented, but kept
/// whole when it arrives in one batch.
#[test]
fn line_mode_matches_one_shot_for_single_line_values() {
    let engine = Engine::builtin();
    let text = corpus();
    let single_line: String = text
        .lines()
        .filter(|l| !l.contains("-----"))
        .collect::<Vec<_>>()
        .join("\n");
    let ops = Operators::default();
    let want = one_shot(&engine, &ops, &single_line);
    let lined = StreamOptions {
        line_mode: true,
        ..tight(&engine, &single_line)
    };
    for chunk in [1, 2, 13, 64] {
        assert_eq!(
            streamed(&engine, &ops, &single_line, chunk, &lined),
            want,
            "chunk {chunk}"
        );
    }
    let key = "-----BEGIN PRIVATE KEY-----\nFAKEFAKEFAKE\n-----END PRIVATE KEY-----\n";
    let per_line = StreamOptions {
        batch: 1,
        ..lined.clone()
    };
    assert!(streamed(&engine, &ops, key, 1, &per_line).contains("FAKEFAKEFAKE"));
    let batched = StreamOptions {
        batch: 4096,
        ..lined
    };
    assert_eq!(streamed(&engine, &ops, key, 1, &batched), "<PRIVATE_KEY>\n");
}

#[test]
fn default_tail_covers_rules_and_terms_and_long_rule_matches_split_as_one_shot() {
    let config = serde_json::json!({
        "rules": [{"name": "blob", "entity": "BLOB", "pattern": "[A-Z]{20,}", "max_length": 64}],
        "dictionaries": [{"name": "staff", "entity": "PERSON", "terms": ["Ada Quill", "J. Roe"]}],
    });
    let engine = Engine::from_json(&config).expect("config");
    let opts = StreamOptions::for_analyzer(&engine.analyzer);
    assert!(opts.max_match >= 64 && opts.max_match >= "Ada Quill".len());
    let rule = serde_json::json!({"rules": [{"name": "r", "entity": "R", "pattern": "x+", "max_length": 100000}]});
    let wide = Engine::from_json(&rule).expect("config");
    assert_eq!(
        StreamOptions::for_analyzer(&wide.analyzer).max_match,
        100000
    );
    let text = format!("{} and Ada Quill, {}\n", "Q".repeat(300), "Z".repeat(30)).repeat(500);
    let ops = Operators::default();
    let want = one_shot(&engine, &ops, &text);
    assert!(want.contains("<BLOB>") && want.contains("<PERSON>"));
    for chunk in [1, 7, 4096] {
        assert_eq!(
            streamed(&engine, &ops, &text, chunk, &opts),
            want,
            "chunk {chunk}"
        );
    }
}

/// Review regressions: each input once split a stream differently from one-shot.
#[test]
fn review_cases_match_one_shot() {
    let ops = Operators::default();
    let builtin = Engine::builtin();
    let defaults = StreamOptions::for_analyzer(&builtin.analyzer);

    // An email inside URL userinfo far behind a cut: the stream must still see the `://`.
    let emails = AnalyzeOptions {
        entities: Some(vec!["EMAIL_ADDRESS".to_string()]),
        ..AnalyzeOptions::default()
    };
    let text = format!(
        "{}https://user:FAKE{}!jane@example.com {}",
        "word ".repeat(13100),
        "p".repeat(96),
        "z".repeat(16417)
    );
    let want = one_shot_with(&builtin, &ops, &text, &emails);
    assert!(
        want.contains("jane@example.com"),
        "a URL password is not an email"
    );
    for chunk in [1, 4096] {
        let got = streamed_with(&builtin, &ops, &text, chunk, &defaults, &emails);
        assert!(got == want, "url userinfo, chunk {chunk}");
    }

    // A rule match must not depend on where the search started.
    let rules = Engine::from_json(&serde_json::json!({
        "rules": [{"name": "t", "entity": "TICKET", "pattern": "T-[0-9]+"}]
    }))
    .expect("config");
    let text = format!("{}T-1234567{}", "a".repeat(65656), "a".repeat(16439));
    let want = one_shot(&rules, &ops, &text);
    assert_eq!(
        want,
        format!("{}<TICKET>{}", "a".repeat(65656), "a".repeat(16439))
    );
    let opts = StreamOptions::for_analyzer(&rules.analyzer);
    for chunk in [1, 7, 4096] {
        assert!(
            streamed(&rules, &ops, &text, chunk, &opts) == want,
            "rule, chunk {chunk}"
        );
    }

    // A match longer than the tail: wait for its end rather than emit past unjudged text.
    let text = format!(
        "{}postgres://app:FAKEpw@db.example.com:5432{}jane@example.com end\n",
        "word ".repeat(14000),
        ",".repeat(81938)
    );
    let want = one_shot(&builtin, &ops, &text);
    assert!(want.contains("<EMAIL_ADDRESS> end"));
    for chunk in [1, 4096] {
        assert!(
            streamed(&builtin, &ops, &text, chunk, &defaults) == want,
            "long, chunk {chunk}"
        );
    }
}

/// Rules (including a group and a rejected empty group), dictionary terms and an allow list,
/// cut constantly.
#[test]
fn caller_config_matches_one_shot_across_cuts() {
    let engine = Engine::from_json(&serde_json::json!({
        "rules": [
            {"name": "ticket", "entity": "TICKET", "pattern": "TK-[0-9]{3,8}"},
            {"name": "ref", "entity": "REF", "pattern": "ref=([A-Z]*)", "group": 1},
            {"name": "blob", "entity": "BLOB", "pattern": "[A-Z]{20,}", "max_length": 48}
        ],
        "dictionaries": [{"name": "staff", "entity": "PERSON", "terms": ["Ada Quill", "J. Roe"]}],
        "allow": ["support@example.com"],
    }))
    .expect("config");
    let line = format!(
        "TK-12345 ref= ref=ABC Ada Quill mailed support@example.com and jane@example.com {} J. Roe TK-1",
        "Q".repeat(130)
    );
    let text = format!("{}\n{}", line, corpus()).repeat(2);
    let ops =
        Operators::from_json(&serde_json::json!({"DEFAULT": {"type": "pseudonym"}})).expect("ops");
    let want = one_shot(&engine, &ops, &text);
    assert!(want.contains("support@example.com") && !want.contains("Ada Quill"));
    let opts = tight(&engine, &text);
    for chunk in 1..=24 {
        let got = streamed(&engine, &ops, &text, chunk, &opts);
        assert!(got == want, "chunk {chunk}");
    }
}
