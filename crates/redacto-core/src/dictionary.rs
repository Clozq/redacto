//! Dictionaries: literal terms (staff names, project code names) found as whole words.
//!
//! All terms of one dictionary share one Aho-Corasick automaton searched with overlapping
//! matches, so a term nested in a longer one is still seen when the longer one is cut by a word
//! edge (`John` in `John Smithson` when `John Smith` is also a term). Overlaps are then resolved
//! with every other finding: the longest valid term wins.

use std::collections::HashSet;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};

/// A letter, digit, `_` or combining mark in any script (`Ann` + U+0301 is one word, not `Ann`).
fn is_word(c: char) -> bool {
    c.is_alphanumeric()
        || c == '_'
        || matches!(c,
            '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}')
}

/// The character ending at byte `i` (`None` at the start or on invalid UTF-8).
pub(crate) fn char_before(hay: &[u8], i: usize) -> Option<char> {
    let from = i.saturating_sub(4);
    (from..i)
        .rev()
        .find(|&j| hay[j] & 0xC0 != 0x80)
        .and_then(|j| std::str::from_utf8(&hay[j..i]).ok())
        .and_then(|s| s.chars().next())
}

/// The character starting at byte `i` (`None` at the end or on invalid UTF-8).
pub(crate) fn char_after(hay: &[u8], i: usize) -> Option<char> {
    let width = match *hay.get(i)? {
        b if b < 0x80 => 1,
        b if b >= 0xF0 => 4,
        b if b >= 0xE0 => 3,
        _ => 2,
    };
    hay.get(i..i + width)
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| s.chars().next())
}

pub(crate) struct Dictionary {
    pub(crate) entity: Arc<str>,
    pub(crate) score: f64,
    automaton: AhoCorasick,
    /// Per term: does it start / end with a word character (only then is that edge checked)?
    edges: Vec<(bool, bool)>,
    /// The longest term, in bytes.
    pub(crate) longest: usize,
}

impl Dictionary {
    /// Build from raw terms: trimmed, blanks dropped, duplicates (after case folding when
    /// `ignore_case`) kept once. Case folding is ASCII-only.
    pub(crate) fn new(
        entity: &str,
        terms: &[String],
        ignore_case: bool,
        score: f64,
    ) -> Result<Dictionary, String> {
        let mut seen = HashSet::new();
        let mut kept: Vec<&str> = Vec::new();
        for t in terms.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
            let folded = if ignore_case {
                t.to_ascii_lowercase()
            } else {
                t.to_string()
            };
            if seen.insert(folded) {
                kept.push(t);
            }
        }
        if kept.is_empty() {
            return Err("has no terms".into());
        }
        let edges = kept
            .iter()
            .map(|t| {
                let first = t.chars().next().is_some_and(is_word);
                let last = t.chars().next_back().is_some_and(is_word);
                (first, last)
            })
            .collect();
        let automaton = AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .ascii_case_insensitive(ignore_case)
            .build(&kept)
            .map_err(|e| format!("cannot build: {e}"))?;
        Ok(Dictionary {
            entity: Arc::from(entity),
            score,
            automaton,
            edges,
            longest: kept.iter().map(|t| t.len()).max().unwrap_or(0),
        })
    }

    /// Every whole-word occurrence of every term, as byte spans (may overlap).
    pub(crate) fn scan(&self, hay: &[u8], mut found: impl FnMut(usize, usize)) {
        for m in self.automaton.find_overlapping_iter(hay) {
            let (first, last) = self.edges[m.pattern().as_usize()];
            let left_ok = !first || !char_before(hay, m.start()).is_some_and(is_word);
            let right_ok = !last || !char_after(hay, m.end()).is_some_and(is_word);
            if left_ok && right_ok {
                found(m.start(), m.end());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans(d: &Dictionary, text: &str) -> Vec<String> {
        let mut out = Vec::new();
        d.scan(text.as_bytes(), |s, e| out.push(text[s..e].to_string()));
        out
    }

    fn dict(terms: &[&str], ignore_case: bool) -> Dictionary {
        let terms: Vec<String> = terms.iter().map(|t| t.to_string()).collect();
        Dictionary::new("PERSON", &terms, ignore_case, 0.85).expect("builds")
    }

    #[test]
    fn whole_words_only() {
        let d = dict(&["Ann"], false);
        assert_eq!(spans(&d, "Ann, Anna, Joann, Ann_x, x Ann"), ["Ann", "Ann"]);
    }

    #[test]
    fn nested_terms_survive_a_cut_longer_term() {
        let d = dict(&["John", "John Smith"], false);
        assert_eq!(spans(&d, "John Smithson"), ["John"]);
        assert_eq!(spans(&d, "John Smith."), ["John", "John Smith"]);
    }

    #[test]
    fn unicode_neighbours_are_word_characters() {
        let d = dict(&["Zoë", "Lee"], false);
        assert_eq!(spans(&d, "Zoëy éLee Zoë·Lee"), ["Zoë", "Lee"]);
        let ann = dict(&["Ann"], false);
        assert!(spans(&ann, "Ann\u{0301}e").is_empty());
    }

    #[test]
    fn ascii_case_folding_and_dedup() {
        let d = dict(&["ada lovelace", "Ada Lovelace", "  ", ""], true);
        assert_eq!(spans(&d, "met ADA LOVELACE today"), ["ADA LOVELACE"]);
        assert_eq!(d.edges.len(), 1);
    }

    #[test]
    fn non_word_edges_are_not_checked() {
        let d = dict(&["@acme"], false);
        assert_eq!(spans(&d, "x@acme."), ["@acme"]);
    }

    #[test]
    fn empty_dictionary_is_an_error() {
        let terms = vec![" ".to_string()];
        assert!(Dictionary::new("X", &terms, true, 0.5).is_err());
    }

    #[test]
    fn neighbours_at_edges_and_invalid_utf8() {
        let hay = b"\xffAnn\xfe";
        assert_eq!(char_before(hay, 1), None);
        assert_eq!(char_after(hay, 4), None);
        assert_eq!(char_after(b"", 0), None);
        assert_eq!(char_before("é".as_bytes(), 2), Some('é'));
    }
}
