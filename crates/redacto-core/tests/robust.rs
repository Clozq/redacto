//! Hostile input never panics: empty, one huge line, invalid UTF-8, NUL bytes.

use redacto_core::{AnalyzeOptions, Analyzer};

fn run(hay: &[u8]) -> usize {
    Analyzer::builtin()
        .analyze(hay, &AnalyzeOptions::default())
        .len()
}

#[test]
fn empty() {
    assert_eq!(run(b""), 0);
}

#[test]
fn ten_megabyte_single_line() {
    let mut hay = b"x".repeat(10 * 1024 * 1024);
    hay.extend_from_slice(b" jane@example.com");
    assert_eq!(run(&hay), 1);
}

#[test]
fn invalid_utf8_and_nul_bytes() {
    let mut hay = vec![0xff, 0xfe, 0x00, 0xc3, 0x28, b' '];
    hay.extend_from_slice(b"jane@example.com\x00203.0.113.9\xff");
    assert_eq!(run(&hay), 2);
}

#[test]
fn long_digit_and_colon_runs() {
    let mut hay = b"1".repeat(100_000);
    hay.extend(b":".repeat(100_000));
    hay.extend(b"-".repeat(100_000));
    assert_eq!(run(&hay), 0);
}

/// Long runs that are rejected used to be rescanned from every start (quadratic). Each input is
/// 200 KB; linear time finishes in milliseconds, quadratic would take minutes.
#[test]
fn rejected_long_runs_stay_linear() {
    let n = 200_000;
    let inputs: Vec<Vec<u8>> = vec![
        [b"a".repeat(n), b".@example.com".to_vec()].concat(),
        [b"a".repeat(n), b"..b@example.com".to_vec()].concat(),
        [
            b"https://u:".to_vec(),
            b"p".repeat(n),
            b"@example.com".to_vec(),
        ]
        .concat(),
        [b"x".to_vec(), b"eyJ".repeat(n / 3), b".eyJabcde.".to_vec()].concat(),
        b"4".repeat(n),
        b"1.".repeat(n / 2),
        b"ab:".repeat(n / 3),
        b"GB82".repeat(n / 4),
    ];
    let analyzer = Analyzer::builtin();
    for hay in inputs {
        let start = std::time::Instant::now();
        analyzer.analyze(&hay, &AnalyzeOptions::default());
        let secs = start.elapsed().as_secs_f64();
        assert!(secs < 3.0, "{secs:.1}s on input starting {:?}", &hay[..12]);
    }
}
