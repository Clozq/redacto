//! Detectors and the analyzer that runs them.
//!
//! Two lanes, one result:
//! - `Solo` detectors start with a rare literal (`@`, `AKIA`, `+`, `:`), so each runs its own
//!   search and the engine skips ahead with that literal's prefilter.
//! - `Digits` detectors (cards, SSNs, NANP phones, IPv4, IBANs) have no such literal; searched
//!   one by one they cost a full pass each. They share one multi-pattern pass that only finds
//!   where some candidate starts; each member then runs its own pattern anchored there. Every
//!   (detector, start) pair a separate scan would try is still tried, so results are identical.
//!
//! Every candidate passes its validator and a neighbour check; overlaps are resolved in one place.
//!
//! Linear time: a rejected candidate retries one byte later, so every pattern that can be
//! rejected for reasons other than its left neighbour has a short bounded length (the email local
//! part is at most 64 bytes). A candidate rejected because its left neighbour is part of a word
//! skips the rest of that word, since every start inside it fails the same check. Long patterns
//! (JWT, URL credentials, private keys) are only ever rejected on their left edge, if at all.
//! Large counted repeats are avoided: they blow up the automaton and slow every search.

use std::sync::Arc;

use regex_automata::util::syntax;
use regex_automata::{meta, Anchored, Input};

use crate::resolve::resolve;
use crate::validate::{check, Check};

/// One detected entity: byte span in the input, entity type and confidence.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub entity: Arc<str>,
    pub start: usize,
    pub end: usize,
    pub score: f64,
}

/// What a match's neighbours must not be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Edge {
    /// Anything goes (the pattern or validator already decides).
    Free,
    /// No letter, digit or `_` on either side.
    Token,
    /// No letter or digit on either side, and no `-`/`.` that continues into a digit
    /// (so nothing is found inside longer numbers, dates or version strings).
    Number,
    /// Like `Number`, and no `:` on either side (IPv6).
    Colon,
}

/// Which search a detector runs in (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lane {
    Solo,
    Digits,
}

pub(crate) struct Detector {
    pub(crate) entity: Arc<str>,
    pub(crate) pattern: String,
    pub(crate) regex: meta::Regex,
    pub(crate) lane: Lane,
    pub(crate) group: usize,
    pub(crate) check: Check,
    pub(crate) edge: Edge,
    pub(crate) score: f64,
}

/// The built-in entity types, in the order their detectors run.
pub const ENTITIES: &[&str] = &[
    "PRIVATE_KEY",
    "JWT",
    "API_KEY",
    "URL_CREDENTIALS",
    "EMAIL_ADDRESS",
    "IBAN_CODE",
    "CREDIT_CARD",
    "US_SSN",
    "PHONE_NUMBER",
    "IP_ADDRESS",
];

/// (entity, pattern, capture group, validator, neighbour rule, score, lane)
type Spec = (&'static str, &'static str, usize, Check, Edge, f64, Lane);

const BUILTIN: &[Spec] = &[
    (
        "PRIVATE_KEY",
        r"(?s)-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----.*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----",
        0,
        Check::None,
        Edge::Free,
        1.0,
        Lane::Solo,
    ),
    (
        "JWT",
        r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*",
        0,
        Check::None,
        Edge::Token,
        0.95,
        Lane::Solo,
    ),
    (
        "API_KEY",
        r"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}",
        0,
        Check::None,
        Edge::Token,
        1.0,
        Lane::Solo,
    ),
    (
        "API_KEY",
        r#"(?i:aws_secret_access_key)["']?\s{0,16}[=:]\s{0,16}["']?([A-Za-z0-9/+]{40})"#,
        1,
        Check::None,
        Edge::Token,
        1.0,
        Lane::Solo,
    ),
    (
        "API_KEY",
        r"sk-[A-Za-z0-9_-]{20,250}",
        0,
        Check::KeyBody,
        Edge::Token,
        1.0,
        Lane::Solo,
    ),
    (
        "API_KEY",
        r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,120}",
        0,
        Check::None,
        Edge::Token,
        1.0,
        Lane::Solo,
    ),
    (
        "API_KEY",
        r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}",
        0,
        Check::None,
        Edge::Token,
        1.0,
        Lane::Solo,
    ),
    (
        "API_KEY",
        r"xox[abposr]-[A-Za-z0-9-]{10,250}",
        0,
        Check::KeyBody,
        Edge::Token,
        1.0,
        Lane::Solo,
    ),
    (
        "API_KEY",
        r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,200}",
        0,
        Check::None,
        Edge::Free,
        1.0,
        Lane::Solo,
    ),
    (
        "API_KEY",
        r"AIza[0-9A-Za-z_-]{35}",
        0,
        Check::None,
        Edge::Token,
        1.0,
        Lane::Solo,
    ),
    (
        "URL_CREDENTIALS",
        r"[A-Za-z][A-Za-z0-9+.-]{1,20}://([^\s/?#@:]*:[^\s/?#@]+)@[^\s/?#]+",
        1,
        Check::None,
        Edge::Free,
        0.95,
        Lane::Solo,
    ),
    (
        "EMAIL_ADDRESS",
        r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}\b",
        0,
        Check::Email,
        Edge::Free,
        1.0,
        Lane::Solo,
    ),
    (
        "IBAN_CODE",
        r"[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?",
        0,
        Check::Iban,
        Edge::Number,
        1.0,
        Lane::Digits,
    ),
    (
        "CREDIT_CARD",
        r"[2-6][0-9]{3}(?:[ -][0-9]{4}){2,3}(?:[ -][0-9]{1,4})?|3[0-9]{3}[ -][0-9]{6}[ -][0-9]{4,5}|[2-6][0-9]{12,18}",
        0,
        Check::Card,
        Edge::Number,
        1.0,
        Lane::Digits,
    ),
    (
        "US_SSN",
        r"[0-9]{3}-[0-9]{2}-[0-9]{4}",
        0,
        Check::Ssn,
        Edge::Number,
        0.85,
        Lane::Digits,
    ),
    (
        "PHONE_NUMBER",
        r"\+[1-9][0-9]{0,3}[ .-]?(?:\([0-9]{1,4}\)[ .-]?)?[0-9]{1,4}(?:[ .-]?[0-9]{1,4}){1,5}",
        0,
        Check::PhoneE164,
        Edge::Number,
        0.75,
        Lane::Solo,
    ),
    (
        "PHONE_NUMBER",
        r"(?:1[ .-])?(?:\([2-9][0-9]{2}\) ?|[2-9][0-9]{2}[ .-])[2-9][0-9]{2}[ .-][0-9]{4}",
        0,
        Check::PhoneNanp,
        Edge::Number,
        0.75,
        Lane::Digits,
    ),
    (
        "IP_ADDRESS",
        r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}",
        0,
        Check::Ipv4,
        Edge::Number,
        0.95,
        Lane::Digits,
    ),
    (
        "IP_ADDRESS",
        r"(?:[0-9A-Fa-f]{1,4})?(?::(?:[0-9A-Fa-f]{1,4})?){2,8}(?:(?:\.[0-9]{1,3}){3})?",
        0,
        Check::Ipv6,
        Edge::Colon,
        0.95,
        Lane::Solo,
    ),
];

/// Options for one `analyze` call.
#[derive(Debug, Clone, Default)]
pub struct AnalyzeOptions {
    /// Only these entity types (`None`: all).
    pub entities: Option<Vec<String>>,
    /// Drop candidates scoring below this before overlaps are resolved.
    pub score_threshold: f64,
}

/// A set of detectors, built once and shared freely across threads.
pub struct Analyzer {
    detectors: Vec<Detector>,
    /// One multi-pattern search over every `Digits` detector, used only to find start points.
    digits: Option<meta::Regex>,
}

/// Build a regex for bytes (matches may split invalid UTF-8; offsets are bytes).
pub(crate) fn build_regex(
    patterns: &[&str],
    unicode: bool,
    prefilter: bool,
) -> Result<meta::Regex, Box<meta::BuildError>> {
    meta::Regex::builder()
        .configure(meta::Config::new().auto_prefilter(prefilter))
        .syntax(syntax::Config::new().unicode(unicode).utf8(false))
        .build_many(patterns)
        .map_err(Box::new)
}

impl Analyzer {
    /// The built-in detectors.
    pub fn builtin() -> Analyzer {
        let detectors = BUILTIN
            .iter()
            .map(
                |&(entity, pattern, group, check, edge, score, lane)| Detector {
                    entity: Arc::from(entity),
                    pattern: pattern.to_string(),
                    // A digits detector only runs anchored, where a prefilter cannot help.
                    regex: build_regex(&[pattern], false, lane == Lane::Solo)
                        .expect("built-in patterns are tested to compile"),
                    lane,
                    group,
                    check,
                    edge,
                    score,
                },
            )
            .collect();
        Analyzer::from_detectors(detectors)
    }

    pub(crate) fn from_detectors(detectors: Vec<Detector>) -> Analyzer {
        let refs: Vec<&str> = detectors
            .iter()
            .filter(|d| d.lane == Lane::Digits)
            .map(|d| d.pattern.as_str())
            .collect();
        // The shared pass has no useful literal either; its prefilter would fire on spaces/dashes.
        let digits = (!refs.is_empty())
            .then(|| build_regex(&refs, false, false).expect("built-in patterns compile"));
        Analyzer { detectors, digits }
    }

    /// Entity types this analyzer can report, each once, in detector order.
    pub fn entities(&self) -> Vec<Arc<str>> {
        let mut out: Vec<Arc<str>> = Vec::new();
        for d in &self.detectors {
            if !out.contains(&d.entity) {
                out.push(d.entity.clone());
            }
        }
        out
    }

    /// Names in `wanted` that no detector reports (callers should refuse them, not get nothing).
    pub fn unknown_entities(&self, wanted: &[String]) -> Vec<String> {
        let known = self.entities();
        wanted
            .iter()
            .filter(|w| !known.iter().any(|k| **k == ***w))
            .cloned()
            .collect()
    }

    /// Find every entity in `hay`: non-overlapping, sorted by start, byte offsets.
    pub fn analyze(&self, hay: &[u8], options: &AnalyzeOptions) -> Vec<Finding> {
        let wanted = |d: &Detector| {
            d.score >= options.score_threshold
                && options
                    .entities
                    .as_ref()
                    .is_none_or(|w| w.iter().any(|e| **e == *d.entity))
        };
        let mut candidates = Vec::new();
        let mut push = |i: usize, start: usize, end: usize| {
            let d = &self.detectors[i];
            candidates.push((
                Finding {
                    entity: d.entity.clone(),
                    start,
                    end,
                    score: d.score,
                },
                i,
            ));
        };
        let mut digit_members = Vec::new();
        for (i, d) in self.detectors.iter().enumerate() {
            if !wanted(d) {
                continue;
            }
            match d.lane {
                Lane::Solo => scan(d, hay, |s, e| push(i, s, e)),
                Lane::Digits => digit_members.push(i),
            }
        }
        if let (Some(digits), false) = (&self.digits, digit_members.is_empty()) {
            scan_digits(digits, &self.detectors, &digit_members, hay, &mut push);
        }
        resolve(candidates)
    }
}

/// Accept a candidate span: non-empty, validator passes, neighbours allowed.
fn accept(d: &Detector, hay: &[u8], span: (usize, usize)) -> Option<(usize, usize)> {
    Some(span)
        .filter(|&(s, e)| e > s)
        .and_then(|span| check(d.check, hay, span))
        .filter(|&(s, e)| edges_ok(d.edge, hay, s, e))
}

/// Run one solo detector over `hay`. A rejected candidate resumes the search one byte after its
/// start, so a valid value hiding behind a failed one is still found.
fn scan(d: &Detector, hay: &[u8], mut found: impl FnMut(usize, usize)) {
    let mut pos = 0;
    let mut caps = d.regex.create_captures();
    while pos <= hay.len() {
        let input = Input::new(hay).range(pos..);
        let (whole, part) = if d.group == 0 {
            match d.regex.search(&input) {
                Some(m) => ((m.start(), m.end()), Some((m.start(), m.end()))),
                None => break,
            }
        } else {
            d.regex.search_captures(&input, &mut caps);
            match caps.get_match() {
                Some(m) => (
                    (m.start(), m.end()),
                    caps.get_group(d.group).map(|g| (g.start, g.end)),
                ),
                None => break,
            }
        };
        match part.and_then(|span| accept(d, hay, span)) {
            Some((s, e)) => {
                found(s, e);
                pos = resume_after(d, whole, e);
            }
            None => pos = resume_rejected(d, hay, whole.0),
        }
    }
}

/// Where the search continues after an accepted match: at the accepted end when the validator
/// trimmed the match (the cut-off part may start the next value), else after the whole match.
fn resume_after(d: &Detector, whole: (usize, usize), accepted_end: usize) -> usize {
    let end = if d.group == 0 { accepted_end } else { whole.1 };
    end.max(whole.0 + 1)
}

/// Where the search continues after a rejected candidate starting at `start`: one byte later,
/// or, when the left neighbour is a word byte for this detector's edge rule, past the whole word
/// (every start inside it has a word byte on its left and fails the same rule).
fn resume_rejected(d: &Detector, hay: &[u8], start: usize) -> usize {
    let word = |b: u8| match d.edge {
        Edge::Free => false,
        Edge::Token => b.is_ascii_alphanumeric() || b == b'_',
        Edge::Number | Edge::Colon => b.is_ascii_alphanumeric(),
    };
    if start > 0 && word(hay[start - 1]) {
        let run = hay[start..].iter().take_while(|&&b| word(b)).count();
        start + run.max(1)
    } else {
        start + 1
    }
}

/// The digits lane: `starts` finds the next position where any member can match; every member
/// is tried anchored there. `next[k]` mirrors a solo scan resuming after an accepted match.
fn scan_digits(
    starts: &meta::Regex,
    detectors: &[Detector],
    members: &[usize],
    hay: &[u8],
    found: &mut impl FnMut(usize, usize, usize),
) {
    let mut next = vec![0; members.len()];
    let mut pos = 0;
    while pos <= hay.len() {
        let Some(m) = starts.search(&Input::new(hay).range(pos..)) else {
            break;
        };
        let s = m.start();
        for (k, &i) in members.iter().enumerate() {
            if s < next[k] {
                continue;
            }
            let d = &detectors[i];
            let anchored = Input::new(hay).range(s..).anchored(Anchored::Yes);
            if let Some(mm) = d.regex.search(&anchored) {
                if let Some((a, b)) = accept(d, hay, (mm.start(), mm.end())) {
                    found(i, a, b);
                    next[k] = resume_after(d, (mm.start(), mm.end()), b);
                }
            }
        }
        pos = s + 1;
    }
}

fn edges_ok(edge: Edge, hay: &[u8], s: usize, e: usize) -> bool {
    let before = s.checked_sub(1).map(|i| hay[i]);
    let after = hay.get(e).copied();
    let digit_at = |i: Option<usize>| i.and_then(|i| hay.get(i)).is_some_and(u8::is_ascii_digit);
    match edge {
        Edge::Free => true,
        Edge::Token => ![before, after]
            .iter()
            .any(|b| b.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')),
        Edge::Number | Edge::Colon => {
            let word = |b: Option<u8>| b.is_some_and(|b| b.is_ascii_alphanumeric());
            // IPv6: a `:` next to the address is a label separator (`ip:2001:db8::1`, `…::1: refused`)
            // unless it continues into more hex or colons.
            let hexish = |i: Option<usize>| {
                i.and_then(|i| hay.get(i))
                    .is_some_and(|b| b.is_ascii_hexdigit() || *b == b':')
            };
            let joins = |b: Option<u8>| b.is_some_and(|b| b == b'-' || b == b'.');
            !(word(before)
                || word(after)
                || edge == Edge::Colon && before == Some(b':') && hexish(s.checked_sub(2))
                || edge == Edge::Colon && after == Some(b':') && hexish(Some(e + 1))
                || joins(before) && digit_at(s.checked_sub(2))
                || joins(after) && digit_at(Some(e + 1)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(String, String)> {
        Analyzer::builtin()
            .analyze(text.as_bytes(), &AnalyzeOptions::default())
            .into_iter()
            .map(|f| (f.entity.to_string(), text[f.start..f.end].to_string()))
            .collect()
    }

    #[test]
    fn builtin_patterns_compile_and_cover_every_entity() {
        let a = Analyzer::builtin();
        let names: Vec<String> = a.entities().iter().map(|e| e.to_string()).collect();
        let mut want: Vec<String> = ENTITIES.iter().map(|e| e.to_string()).collect();
        let mut got = names.clone();
        want.sort();
        got.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn mixed_line() {
        let got = found("user jane@example.com from 203.0.113.9 paid with 4111 1111 1111 1111.");
        assert_eq!(
            got,
            vec![
                ("EMAIL_ADDRESS".into(), "jane@example.com".into()),
                ("IP_ADDRESS".into(), "203.0.113.9".into()),
                ("CREDIT_CARD".into(), "4111 1111 1111 1111".into()),
            ]
        );
    }

    #[test]
    fn nothing_inside_longer_numbers_or_versions() {
        assert!(found("id 41111111111111110000 v1.2.3.4 1.2.3.4.5 2026-12-08").is_empty());
    }
}
