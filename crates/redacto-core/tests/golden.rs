//! Runs every case in `tests/golden/*.jsonl` against the core.

use redacto_core::{
    char_offset, char_offsets, redact, AnalyzeOptions, Analyzer, Key, Operators, Session,
    TokenStyle,
};
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

#[derive(Deserialize)]
struct Case {
    #[serde(rename = "fn")]
    function: String,
    input: serde_json::Value,
    expected: serde_json::Value,
}

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden")
}

fn all_cases() -> Vec<(String, Case)> {
    let mut files: Vec<PathBuf> = fs::read_dir(golden_dir())
        .expect("tests/golden exists")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for path in files {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {name}: {e}"));
        for (i, line) in text.lines().filter(|l| !l.trim().is_empty()).enumerate() {
            let case: Case =
                serde_json::from_str(line).unwrap_or_else(|e| panic!("{name} line {}: {e}", i + 1));
            out.push((format!("{name}:{}", i + 1), case));
        }
    }
    out
}

#[test]
fn golden() {
    let analyzer = Analyzer::builtin();
    let mut failures = Vec::new();
    let mut count = 0;
    for (at, case) in all_cases() {
        count += 1;
        let got = match case.function.as_str() {
            "char_offset" => {
                let text = case.input["text"].as_str().expect("input.text is a string");
                let byte = case.input["byte"].as_u64().expect("input.byte is a number");
                serde_json::json!(char_offset(text, byte as usize))
            }
            "analyze" => analyze(&analyzer, &case.input),
            "redact" => redact_case(&analyzer, &case.input),
            other => panic!("{at}: no runner for fn {other:?}"),
        };
        if got != case.expected {
            failures.push(format!("{at}: expected {}, got {got}", case.expected));
        }
    }
    assert!(count > 0, "no golden cases found");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Findings as `[entity, start, end, score]` with character offsets (the Python contract).
fn analyze(analyzer: &Analyzer, input: &serde_json::Value) -> serde_json::Value {
    let text = input["text"].as_str().expect("input.text is a string");
    let options = AnalyzeOptions {
        entities: input.get("entities").map(|e| {
            e.as_array()
                .expect("entities is a list")
                .iter()
                .map(|v| v.as_str().expect("entity is a string").to_string())
                .collect()
        }),
        score_threshold: input
            .get("score_threshold")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0),
    };
    let found = analyzer.analyze(text.as_bytes(), &options);
    let bytes: Vec<usize> = found.iter().flat_map(|f| [f.start, f.end]).collect();
    let chars = char_offsets(text, &bytes);
    serde_json::Value::Array(
        found
            .iter()
            .zip(chars.chunks(2))
            .map(|(f, c)| serde_json::json!([&*f.entity, c[0], c[1], f.score]))
            .collect(),
    )
}

/// `{"text", "items": [[start, end, entity, new_text, operator]]}` with character offsets.
fn redact_case(analyzer: &Analyzer, input: &serde_json::Value) -> serde_json::Value {
    let text = input["text"].as_str().expect("input.text is a string");
    let key = input["key"].as_str().expect("input.key is a string");
    let style = TokenStyle {
        hash_length: input
            .get("hash_length")
            .and_then(|v| v.as_u64())
            .map_or(8, |n| n as usize),
        ..TokenStyle::default()
    };
    let ops = input.get("operators").map_or_else(Operators::default, |o| {
        Operators::from_json(o).expect("golden operators parse")
    });
    let mut session = Session::new(Key::derive(key.as_bytes()), style).expect("valid style");
    let found = analyzer.analyze(text.as_bytes(), &AnalyzeOptions::default());
    let out = redact(text, &found, &ops, &mut session);
    let bytes: Vec<usize> = out.items.iter().flat_map(|i| [i.start, i.end]).collect();
    let chars = char_offsets(&out.text, &bytes);
    let items: Vec<serde_json::Value> = out
        .items
        .iter()
        .zip(chars.chunks(2))
        .map(|(i, c)| serde_json::json!([c[0], c[1], &*i.entity, i.text, i.operator]))
        .collect();
    serde_json::json!({"text": out.text, "items": items})
}
