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
//! Custom rules join the solo lane; dictionaries and caller spans join before overlaps are
//! resolved; allow-listed values are dropped there too.
//!
//! Linear time: a rejected candidate retries one byte later, so every pattern that can be
//! rejected for reasons other than its left neighbour has a short bounded length (the email local
//! part is at most 64 bytes). A candidate rejected because its left neighbour is part of a word
//! skips the rest of that word, since every start inside it fails the same check. Long patterns
//! (JWT, URL credentials, private keys) are only ever rejected on their left edge, if at all.
//! Large counted repeats are avoided: they blow up the automaton and slow every search.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use regex_automata::util::syntax;
use regex_automata::{meta, Anchored, Input};

use crate::dictionary::Dictionary;
use crate::pseudonym::normalize;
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
    /// Caller rules only: no match is longer than this many bytes, so each search looks at most
    /// twice this far ahead. Bounds the work per match (see `scan`).
    pub(crate) window: Option<usize>,
}

/// Most threads a batch uses.
pub const MAX_BATCH_THREADS: usize = 8;

/// Longest built-in match a stream keeps whole (private key blocks, JWTs); a longer one makes
/// the stream wait for its end.
pub const BUILTIN_MAX_MATCH: usize = 16 * 1024;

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

/// Values never reported, compared per entity after normalization.
#[derive(Default)]
pub(crate) struct Allow {
    values: Vec<String>,
    by_entity: HashMap<String, HashSet<String>>,
}

impl Allow {
    /// `entities`: the names to precompute; others are normalized on demand.
    pub(crate) fn new(values: Vec<String>, entities: &[String]) -> Allow {
        let by_entity = entities
            .iter()
            .map(|e| (e.clone(), values.iter().map(|v| normalize(e, v)).collect()))
            .collect();
        Allow { values, by_entity }
    }

    fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    fn allows(&self, entity: &str, text: &str) -> bool {
        let n = normalize(entity, text);
        match self.by_entity.get(entity) {
            Some(set) => set.contains(&n),
            None => self.values.iter().any(|v| normalize(entity, v) == n),
        }
    }
}

/// A set of detectors, built once and shared freely across threads.
pub struct Analyzer {
    detectors: Vec<Detector>,
    /// One multi-pattern search over every `Digits` detector, run anchored to find start
    /// points, and the bytes any of them can begin with.
    digits: Option<(meta::Regex, [bool; 256])>,
    dictionaries: Vec<Dictionary>,
    allow: Allow,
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

/// A caller's regex rule as a solo detector: Unicode on, no validator, no edge rule (the
/// pattern says where words end). The caller checked `group` exists.
pub(crate) fn rule_detector(
    entity: &str,
    regex: meta::Regex,
    pattern: &str,
    group: usize,
    score: f64,
    window: usize,
) -> Detector {
    Detector {
        entity: Arc::from(entity),
        pattern: pattern.to_string(),
        regex,
        lane: Lane::Solo,
        group,
        check: Check::None,
        edge: Edge::Free,
        score,
        window: Some(window.max(1)),
    }
}

impl Analyzer {
    /// The built-in detectors.
    pub fn builtin() -> Analyzer {
        Analyzer::from_detectors(Analyzer::builtin_detectors(&[]))
    }

    /// The built-in detectors minus the `disabled` entity types.
    pub(crate) fn builtin_detectors(disabled: &[String]) -> Vec<Detector> {
        BUILTIN
            .iter()
            .filter(|row| !disabled.iter().any(|d| d == row.0))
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
                    window: None,
                },
            )
            .collect()
    }

    pub(crate) fn from_detectors(detectors: Vec<Detector>) -> Analyzer {
        Analyzer::from_parts(detectors, Vec::new(), Allow::default())
    }

    pub(crate) fn from_parts(
        detectors: Vec<Detector>,
        dictionaries: Vec<Dictionary>,
        allow: Allow,
    ) -> Analyzer {
        let refs: Vec<&str> = detectors
            .iter()
            .filter(|d| d.lane == Lane::Digits)
            .map(|d| d.pattern.as_str())
            .collect();
        // The shared pass has no useful literal either; its prefilter would fire on spaces/dashes.
        let digits = (!refs.is_empty()).then(|| {
            let regex = build_regex(&refs, false, false).expect("built-in patterns compile");
            (regex, first_bytes(&refs))
        });
        Analyzer {
            detectors,
            digits,
            dictionaries,
            allow,
        }
    }

    /// Entity types this analyzer can report, each once: detectors, then dictionaries.
    pub fn entities(&self) -> Vec<Arc<str>> {
        let mut out: Vec<Arc<str>> = Vec::new();
        let names = self.detectors.iter().map(|d| &d.entity);
        for e in names.chain(self.dictionaries.iter().map(|d| &d.entity)) {
            if !out.contains(e) {
                out.push(e.clone());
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

    /// The longest match any detector here can report (bytes): built-ins up to
    /// `BUILTIN_MAX_MATCH`, each rule's `max_length`, the longest dictionary term. A stream holds
    /// back this much so no value is cut between chunks.
    pub fn max_match(&self) -> usize {
        let rules = self.detectors.iter().filter_map(|d| d.window).max();
        let terms = self.dictionaries.iter().map(|d| d.longest).max();
        BUILTIN_MAX_MATCH
            .max(rules.unwrap_or(0))
            .max(terms.unwrap_or(0))
    }

    /// Find every entity in `hay`: non-overlapping, sorted by start, byte offsets.
    pub fn analyze(&self, hay: &[u8], options: &AnalyzeOptions) -> Vec<Finding> {
        self.analyze_with(hay, options, &[])
    }

    /// `analyze`, plus the caller's own spans (from their NER, say) competing under the same
    /// options, allow-list and overlap rules. Spans that are empty or reach past `hay` are
    /// ignored (the Python binding refuses them before they get here).
    pub fn analyze_with(
        &self,
        hay: &[u8],
        options: &AnalyzeOptions,
        extra: &[Finding],
    ) -> Vec<Finding> {
        resolve(self.candidates(hay, options, extra, 0, None), hay)
    }

    /// `analyze_with` over many texts on at most `threads` threads (0: one per CPU, capped at
    /// `MAX_BATCH_THREADS`); results in input order. `extras[i]` belongs to `texts[i]` (missing:
    /// none).
    pub fn analyze_batch(
        &self,
        texts: &[&str],
        options: &AnalyzeOptions,
        extras: &[Vec<Finding>],
        threads: usize,
    ) -> Vec<Vec<Finding>> {
        use rayon::prelude::*;
        let threads = batch_threads(threads);
        let none: &[Finding] = &[];
        let one = |(i, text): (usize, &&str)| {
            let extra = extras.get(i).map_or(none, Vec::as_slice);
            self.analyze_with(text.as_bytes(), options, extra)
        };
        if threads == 1 || texts.len() < 2 {
            return texts.iter().enumerate().map(one).collect();
        }
        match pool(threads) {
            Some(pool) => pool.install(|| texts.par_iter().enumerate().map(one).collect()),
            None => texts.iter().enumerate().map(one).collect(),
        }
    }

    /// Every candidate starting at or after `from` (bytes before it are context only: word and
    /// number edges see them, and each search starts at `from` exactly as a whole-input search
    /// would resume there when no match crosses it). Overlaps are not resolved yet; the second
    /// value is the candidate's rank among detectors (lower wins ties). `reach` collects the
    /// bytes each match looked at (the whole regex match, which may be wider than the reported
    /// group, as for `aws_secret_access_key = <key>`), so a stream never cuts through one.
    pub(crate) fn candidates(
        &self,
        hay: &[u8],
        options: &AnalyzeOptions,
        extra: &[Finding],
        from: usize,
        mut reach: Option<&mut Vec<(usize, usize)>>,
    ) -> Vec<(Finding, usize)> {
        let wanted_entity = |entity: &str, score: f64| {
            score >= options.score_threshold
                && options
                    .entities
                    .as_ref()
                    .is_none_or(|w| w.iter().any(|e| e == entity))
        };
        let wanted = |d: &Detector| wanted_entity(&d.entity, d.score);
        let mut candidates = Vec::new();
        let mut push = |i: usize, start: usize, end: usize, whole: (usize, usize)| {
            let d = &self.detectors[i];
            if let Some(r) = reach.as_deref_mut() {
                r.push((start.min(whole.0), end.max(whole.1)));
            }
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
        let mut skips = Vec::new();
        for (i, d) in self.detectors.iter().enumerate() {
            if !wanted(d) {
                continue;
            }
            match d.lane {
                Lane::Solo => scan(
                    d,
                    hay,
                    from,
                    |s, e, w| push(i, s, e, w),
                    |a, b| skips.push((a, b)),
                ),
                Lane::Digits => digit_members.push(i),
            }
        }
        if let (Some((digits, first)), false) = (&self.digits, digit_members.is_empty()) {
            scan_digits(
                digits,
                first,
                &self.detectors,
                &digit_members,
                hay,
                from,
                &mut push,
            );
        }
        if let Some(r) = reach.as_deref_mut() {
            r.extend(skips);
        }
        let first_dictionary = self.detectors.len();
        for (j, d) in self.dictionaries.iter().enumerate() {
            if wanted_entity(&d.entity, d.score) {
                let finding = |start, end| Finding {
                    entity: d.entity.clone(),
                    start,
                    end,
                    score: d.score,
                };
                d.scan(hay, |s, e| {
                    if s >= from {
                        if let Some(r) = reach.as_deref_mut() {
                            r.push((s, e));
                        }
                        candidates.push((finding(s, e), first_dictionary + j));
                    }
                });
            }
        }
        let caller = first_dictionary + self.dictionaries.len();
        for f in extra {
            if f.start < f.end && f.end <= hay.len() && wanted_entity(&f.entity, f.score) {
                if let Some(r) = reach.as_deref_mut() {
                    r.push((f.start, f.end));
                }
                candidates.push((f.clone(), caller));
            }
        }
        if !self.allow.is_empty() {
            candidates.retain(|(f, _)| {
                !self
                    .allow
                    .allows(&f.entity, &String::from_utf8_lossy(&hay[f.start..f.end]))
            });
        }
        candidates
    }
}

/// Accept a candidate span: non-empty, validator passes, neighbours allowed.
fn accept(d: &Detector, hay: &[u8], span: (usize, usize)) -> Option<(usize, usize)> {
    Some(span)
        .filter(|&(s, e)| e > s)
        .and_then(|span| check(d.check, hay, span))
        .filter(|&(s, e)| edges_ok(d.edge, hay, s, e))
}

/// Run one solo detector over `hay` from `from`. A rejected candidate resumes the search one
/// byte after its start, so a valid value hiding behind a failed one is still found.
///
/// A caller's rule (`window` = its max length `w`) reports, for each start, the match found
/// anchored there within `w` bytes: the same whatever position the search began at, so a
/// stream restarting at a cut agrees with a whole-input run, and a long match is covered in
/// back-to-back pieces of at most `w`. Each search looks at most `2w` ahead: a leftmost-first
/// search may run to the end of the input deciding between branches (`a*b|a` on a long run of
/// `a`), quadratic when repeated per match. Any start in the window's first half has `w` bytes
/// of room, so finding nothing there (or only later starts) skips that half exactly.
fn scan(
    d: &Detector,
    hay: &[u8],
    from: usize,
    mut found: impl FnMut(usize, usize, (usize, usize)),
    mut skipped: impl FnMut(usize, usize),
) {
    let mut pos = from;
    let mut caps = d.regex.create_captures();
    while pos <= hay.len() {
        let (whole, part) = match d.window {
            None => match search(d, hay, pos..hay.len(), false, &mut caps) {
                Some(hit) => hit,
                None => break,
            },
            Some(w) => {
                let end = pos.saturating_add(2 * w).min(hay.len());
                let first = search(d, hay, pos..end, false, &mut caps).map(|(m, _)| m.0);
                let start = match first {
                    Some(s) if s <= pos + w || end == hay.len() => s,
                    _ if end < hay.len() => {
                        pos += w + 1;
                        continue;
                    }
                    _ => break,
                };
                let limit = start.saturating_add(w).min(hay.len());
                match search(d, hay, start..limit, true, &mut caps) {
                    Some(hit) => hit,
                    None => {
                        pos = start + 1; // only longer than `w` here: not a match
                        continue;
                    }
                }
            }
        };
        match part.and_then(|span| accept(d, hay, span)) {
            Some((s, e)) => {
                found(s, e, whole);
                pos = resume_after(d, whole, e);
            }
            // A caller's rule is only ever rejected for an empty group: everything up to the
            // whole match's end would give the same answer, so skip it (keeps rules linear).
            // A stream must not cut inside that skip.
            None if d.check == Check::None && d.edge == Edge::Free => {
                skipped(whole.0, whole.1);
                pos = whole.1.max(whole.0 + 1);
            }
            None => pos = resume_rejected(d, hay, whole.0),
        }
    }
}

type Hit = ((usize, usize), Option<(usize, usize)>);

/// One search in `range`: the whole match and the reported group's span.
fn search(
    d: &Detector,
    hay: &[u8],
    range: std::ops::Range<usize>,
    anchored: bool,
    caps: &mut regex_automata::util::captures::Captures,
) -> Option<Hit> {
    let mut input = Input::new(hay).range(range);
    if anchored {
        input = input.anchored(Anchored::Yes);
    }
    if d.group == 0 {
        d.regex
            .search(&input)
            .map(|m| ((m.start(), m.end()), Some((m.start(), m.end()))))
    } else {
        d.regex.search_captures(&input, caps);
        caps.get_match().map(|m| {
            (
                (m.start(), m.end()),
                caps.get_group(d.group).map(|g| (g.start, g.end)),
            )
        })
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

/// The digits lane: at each position where any member could start, one anchored search of
/// `starts` (all members at once) says whether one matches; if so every member is tried anchored
/// there. `next[k]` mirrors a solo scan resuming after an accepted match.
///
/// Every member keeps its match's start (its validator only trims the end) and needs a
/// non-alphanumeric byte on its left (`Edge::Number`), so a position whose left neighbour is
/// alphanumeric is never tried, nor one whose byte cannot begin any member (`first`)
/// (`digit_lane_members_keep_their_start` holds that rule). No search ever runs backwards.
fn scan_digits(
    starts: &meta::Regex,
    first: &[bool; 256],
    detectors: &[Detector],
    members: &[usize],
    hay: &[u8],
    from: usize,
    found: &mut impl FnMut(usize, usize, usize, (usize, usize)),
) {
    let mut next = vec![from; members.len()];
    let mut word = from > 0 && hay[from - 1].is_ascii_alphanumeric();
    for (s, &byte) in hay.iter().enumerate().skip(from) {
        let try_here = !word && first[usize::from(byte)];
        word = byte.is_ascii_alphanumeric();
        if !try_here {
            continue;
        }
        let here = |r: &meta::Regex| r.search(&Input::new(hay).range(s..).anchored(Anchored::Yes));
        if here(starts).is_none() {
            continue;
        }
        for (k, &i) in members.iter().enumerate() {
            if s < next[k] {
                continue;
            }
            let d = &detectors[i];
            if let Some(mm) = here(&d.regex) {
                if let Some((a, b)) = accept(d, hay, (mm.start(), mm.end())) {
                    found(i, a, b, (mm.start(), mm.end()));
                    next[k] = resume_after(d, (mm.start(), mm.end()), b);
                }
            }
        }
    }
}

/// Bytes a match of any of `patterns` can begin with (all of them if one can match empty or
/// the set cannot be worked out).
fn first_bytes(patterns: &[&str]) -> [bool; 256] {
    use regex_syntax::hir::literal::{ExtractKind, Extractor};
    let mut extractor = Extractor::new();
    extractor
        .kind(ExtractKind::Prefix)
        .limit_class(256)
        .limit_literal_len(1)
        .limit_total(512);
    let config = syntax::Config::new().unicode(false).utf8(false);
    let mut set = [false; 256];
    for pattern in patterns {
        let Ok(hir) = syntax::parse_with(pattern, &config) else {
            return [true; 256];
        };
        match extractor.extract(&hir).literals() {
            Some(lits) if lits.iter().all(|l| !l.as_bytes().is_empty()) => {
                for l in lits {
                    set[usize::from(l.as_bytes()[0])] = true;
                }
            }
            _ => return [true; 256],
        }
    }
    set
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

/// Threads a batch uses: `threads` (0: one per CPU), between 1 and `MAX_BATCH_THREADS`.
fn batch_threads(threads: usize) -> usize {
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    if threads == 0 { cpus } else { threads }.clamp(1, MAX_BATCH_THREADS)
}

/// One shared pool per thread count (at most `MAX_BATCH_THREADS` of them), built on first use.
pub(crate) fn pool(threads: usize) -> Option<std::sync::Arc<rayon::ThreadPool>> {
    use std::sync::{Arc, Mutex, OnceLock};
    static POOLS: OnceLock<Mutex<Vec<Option<Arc<rayon::ThreadPool>>>>> = OnceLock::new();
    let pools = POOLS.get_or_init(|| Mutex::new(vec![None; MAX_BATCH_THREADS + 1]));
    let mut pools = pools
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let threads = batch_threads(threads);
    if threads == 1 {
        return None;
    }
    if pools[threads].is_none() {
        let built = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("redacto-batch-{i}"))
            .build()
            .ok()?;
        pools[threads] = Some(Arc::new(built));
    }
    pools[threads].clone()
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
    fn digit_lane_members_keep_their_start() {
        // `scan_digits` skips starts with an alphanumeric left neighbour: sound only while every
        // member needs a clean left edge and its validator never moves the start.
        for &(entity, _, group, check, edge, _, lane) in BUILTIN {
            if lane == Lane::Digits {
                assert_eq!(group, 0, "{entity}");
                assert!(matches!(edge, Edge::Number | Edge::Colon), "{entity}");
                assert!(
                    matches!(
                        check,
                        Check::Ssn | Check::Card | Check::Iban | Check::Ipv4 | Check::PhoneNanp
                    ),
                    "{entity}: {check:?} may move the start"
                );
            }
        }
    }

    /// The digits lane as it was before the start skipping: an unanchored search for the next
    /// start, every member tried anchored there, then one byte on.
    fn reference_digits(a: &Analyzer, members: &[usize], hay: &[u8], from: usize) -> Vec<Hit4> {
        let (starts, _) = a.digits.as_ref().expect("built-ins have a digits lane");
        let mut out = Vec::new();
        let mut next = vec![from; members.len()];
        let mut pos = from;
        while pos <= hay.len() {
            let Some(m) = starts.search(&Input::new(hay).range(pos..)) else {
                break;
            };
            let s = m.start();
            for (k, &i) in members.iter().enumerate() {
                let d = &a.detectors[i];
                let anchored = Input::new(hay).range(s..).anchored(Anchored::Yes);
                if s >= next[k] {
                    if let Some(mm) = d.regex.search(&anchored) {
                        if let Some((x, y)) = accept(d, hay, (mm.start(), mm.end())) {
                            out.push((i, x, y, (mm.start(), mm.end())));
                            next[k] = resume_after(d, (mm.start(), mm.end()), y);
                        }
                    }
                }
            }
            pos = s + 1;
        }
        out
    }

    type Hit4 = (usize, usize, usize, (usize, usize));

    #[test]
    fn digit_lane_matches_the_unskipped_scan() {
        let a = Analyzer::builtin();
        let (starts, first) = a.digits.as_ref().expect("built-ins have a digits lane");
        let members: Vec<usize> = (0..a.detectors.len())
            .filter(|&i| a.detectors[i].lane == Lane::Digits)
            .collect();
        let pieces = [
            "4111 1111 1111 1111",
            "4111111111111111",
            "3782-822463-10005",
            "GB82TEST12345678901234",
            "NL91 TEST 0417 1643 00",
            "987-65-4321",
            "(212) 555-0142",
            "1-212-555-0101",
            "212.555.0199",
            "192.0.2.1",
            "203.0.113.255",
            "2026-12-08",
            "10:47:00",
            "v1.2.3",
            "x",
            "A",
            "Q7",
            "é",
            "—",
            " ",
            "-",
            ".",
            "(",
            ")",
            "+",
            ":",
            ",",
            "=",
            "0",
            "9",
            "12",
            "\n",
        ];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rand = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        for _ in 0..4000 {
            let mut text = String::new();
            for _ in 0..rand(12) {
                text.push_str(pieces[rand(pieces.len())]);
            }
            let hay = text.as_bytes();
            let from = rand(hay.len() + 1);
            let mut got = Vec::new();
            scan_digits(
                starts,
                first,
                &a.detectors,
                &members,
                hay,
                from,
                &mut |i, x, y, w| got.push((i, x, y, w)),
            );
            assert_eq!(
                got,
                reference_digits(&a, &members, hay, from),
                "{text:?} from {from}"
            );
        }
    }

    #[test]
    fn first_bytes_of_the_digit_lane() {
        let set = first_bytes(&[r"[0-9]{3}-[0-9]{2}", r"(?:1[ .-])?\([2-9]", r"[A-Z]{2}"]);
        let want: Vec<u8> = b"("
            .iter()
            .copied()
            .chain(b'0'..=b'9')
            .chain(b'A'..=b'Z')
            .collect();
        let got: Vec<u8> = (0..=255u8).filter(|&b| set[usize::from(b)]).collect();
        assert_eq!(got, want);
        assert!(
            first_bytes(&["a?"]).iter().all(|&b| b),
            "empty match: every byte"
        );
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
