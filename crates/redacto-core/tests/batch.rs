//! F10 T1: a parallel batch gives exactly what analyzing each text does, in input order.

use redacto_core::{AnalyzeOptions, Engine, Finding};

#[test]
fn batch_equals_one_by_one_for_every_thread_count() {
    let engine = Engine::builtin();
    let lines = [
        "mail jane@example.com",
        "",
        "card 4111 1111 1111 1111 and ip 203.0.113.9",
        "nothing here",
        "Ünï +1 212-555-0123",
    ];
    let texts: Vec<String> = (0..500)
        .map(|i| format!("{} #{i}", lines[i % lines.len()]))
        .collect();
    let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
    let options = AnalyzeOptions::default();
    let want: Vec<Vec<Finding>> = refs
        .iter()
        .map(|t| engine.analyzer.analyze(t.as_bytes(), &options))
        .collect();
    for threads in [0, 1, 2, 4, 64] {
        assert_eq!(
            engine.analyzer.analyze_batch(&refs, &options, &[], threads),
            want
        );
    }
    // Caller spans line up with their own text.
    let extras = vec![
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![Finding {
            entity: "PERSON".into(),
            start: 0,
            end: 7,
            score: 0.9,
        }],
    ];
    let got = engine
        .analyzer
        .analyze_batch(&refs[..4], &options, &extras, 4);
    assert_eq!(&*got[3][0].entity, "PERSON");
    assert!(got[..3]
        .iter()
        .all(|f| f.iter().all(|x| &*x.entity != "PERSON")));
    assert!(engine
        .analyzer
        .analyze_batch(&[], &options, &[], 4)
        .is_empty());
}

#[test]
fn redact_batch_equals_redact_in_order_with_one_session() {
    use redacto_core::{redact, redact_batch, Key, Operators, Session, TokenStyle};
    let engine = Engine::builtin();
    let texts: Vec<String> = (0..300)
        .map(|i| {
            format!(
                "mail user{}@example.com, card 4111 1111 1111 1111 #{i}",
                i % 37
            )
        })
        .collect();
    let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
    let options = AnalyzeOptions::default();
    let found = engine.analyzer.analyze_batch(&refs, &options, &[], 4);
    let style = TokenStyle {
        hash_length: 4,
        ..TokenStyle::default()
    };
    for ops in [
        serde_json::json!({"DEFAULT": {"type": "pseudonym"}}),
        serde_json::json!({"DEFAULT": {"type": "hash"}, "EMAIL_ADDRESS": {"type": "synthetic"}}),
    ] {
        let ops = Operators::from_json(&ops).expect("ops");
        let mut one = Session::new(Key::derive(b"FAKE-b"), style.clone()).expect("s");
        let want: Vec<_> = refs
            .iter()
            .zip(&found)
            .map(|(t, f)| redact(t, f, &ops, &mut one))
            .collect();
        let mut many = Session::new(Key::derive(b"FAKE-b"), style.clone()).expect("s");
        assert_eq!(redact_batch(&refs, &found, &ops, &mut many, 4), want);
        assert_eq!(many.len(), one.len());
    }
}
