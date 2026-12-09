//! Throughput smoke test (spec target: ≥ 200 MB/s single thread on mixed logs).
//! Ignored by default; `make bench-smoke` runs it on a release build.

use std::time::Instant;

use redacto_core::{redact, AnalyzeOptions, Analyzer, Key, Operators, Session, TokenStyle};

/// A deterministic ~50 MB mixed log: about one in four lines carries a synthetic value.
fn corpus(target: usize) -> Vec<u8> {
    let extras = [
        "user=jane.doe@example.com",
        "ip=203.0.113.42",
        "card=4111 1111 1111 1111",
        "phone=+1 212-555-0123",
        "key=AKIAIOSFODNN7EXAMPLE",
    ];
    let mut out = Vec::with_capacity(target + 256);
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut n: u64 = 0;
    while out.len() < target {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        n += 1;
        let line = format!(
            "2026-12-08T10:{:02}:{:02}.{:03}Z INFO svc=orders req_id={:016x} path=/api/v2/orders/{} status={} dur={}ms version=1.{}.{} {}\n",
            n % 60,
            (n / 60) % 60,
            n % 1000,
            state,
            state % 1_000_000,
            [200, 201, 404, 500][(state % 4) as usize],
            state % 900,
            state % 10,
            state % 20,
            if state % 4 == 0 { extras[(state % 5) as usize] } else { "msg=\"request handled ok\"" },
        );
        out.extend_from_slice(line.as_bytes());
    }
    out
}

#[test]
#[ignore = "release-mode throughput check; run with make bench-smoke"]
fn mixed_log_throughput() {
    let hay = corpus(50 * 1024 * 1024);
    let analyzer = Analyzer::builtin();
    let options = AnalyzeOptions::default();
    analyzer.analyze(&hay[..1024 * 1024], &options); // warm up
    let start = Instant::now();
    let found = analyzer.analyze(&hay, &options);
    let secs = start.elapsed().as_secs_f64();
    let mbps = hay.len() as f64 / secs / 1e6;
    println!(
        "throughput: {mbps:.0} MB/s over {} MB, {} findings",
        hay.len() / 1_000_000,
        found.len()
    );
    assert!(!found.is_empty());
    assert!(
        mbps >= 200.0,
        "throughput {mbps:.0} MB/s is under the 200 MB/s target"
    );
}

#[test]
#[ignore = "diagnostic: per-entity throughput; run with make bench-smoke"]
fn per_entity_throughput() {
    let hay = corpus(20 * 1024 * 1024);
    let analyzer = Analyzer::builtin();
    for entity in redacto_core::ENTITIES {
        let options = AnalyzeOptions {
            entities: Some(vec![entity.to_string()]),
            ..Default::default()
        };
        let start = Instant::now();
        let n = analyzer.analyze(&hay, &options).len();
        let mbps = hay.len() as f64 / start.elapsed().as_secs_f64() / 1e6;
        println!("{entity:16} {mbps:8.0} MB/s  {n} findings");
    }
}

#[test]
#[ignore = "release-mode throughput check; run with make bench-smoke"]
fn restore_throughput() {
    let hay = corpus(50 * 1024 * 1024);
    let text = std::str::from_utf8(&hay).expect("ascii corpus");
    let mut session = Session::new(Key::derive(b"FAKE-bench"), TokenStyle::default()).expect("s");
    for i in 0..1000 {
        session.pseudonym("EMAIL_ADDRESS", &format!("user{i}@example.com"));
    }
    let analyzer = Analyzer::builtin();
    let found = analyzer.analyze(&hay, &AnalyzeOptions::default());
    let ops =
        Operators::from_json(&serde_json::json!({"DEFAULT": {"type": "pseudonym"}})).expect("ops");
    let red = redact(text, &found, &ops, &mut session).text;
    session.restore(&red[..1024 * 1024]); // warm up, builds the finder
    let start = Instant::now();
    let back = session.restore(&red);
    let mbps = red.len() as f64 / start.elapsed().as_secs_f64() / 1e6;
    println!(
        "restore: {mbps:.0} MB/s over {} MB, {} surrogates",
        red.len() / 1_000_000,
        session.len()
    );
    assert_eq!(back.len(), hay.len());
    assert!(
        mbps >= 200.0,
        "restore {mbps:.0} MB/s is under the 200 MB/s target"
    );
}

#[test]
#[ignore = "diagnostic: batch scaling; run with make bench-smoke"]
fn batch_scaling() {
    let msg = "Hi team, customer {i} wrote in about order {i}. Email jane{i}@example.com or call +1 212-555-0100; card 4111 1111 1111 1111 was declined. Please follow up.";
    let texts: Vec<String> = (0..100_000)
        .map(|i| msg.replace("{i}", &i.to_string()))
        .collect();
    let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
    let analyzer = Analyzer::builtin();
    let options = AnalyzeOptions::default();
    for threads in [1, 2, 4, 8] {
        let start = Instant::now();
        let out = analyzer.analyze_batch(&refs, &options, &[], threads);
        println!(
            "batch {threads} threads: {:.3}s ({} texts)",
            start.elapsed().as_secs_f64(),
            out.len()
        );
    }
}
