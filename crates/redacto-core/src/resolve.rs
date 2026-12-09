//! Overlap resolution: one finding per span, and nothing a candidate covered is left in clear.
//!
//! A redactor must never leave part of a detected value visible, so coverage wins over score:
//! 1. A candidate inside another candidate is dropped, whatever its score (a caller's `PERSON`
//!    span inside URL credentials must not leave the password visible). Of identical spans the
//!    best-ranked one stays.
//! 2. The rest are taken best-ranked first. A candidate overlapping ones already taken keeps
//!    only the parts they do not cover (trimmed of whitespace; parts with no letter or digit are
//!    dropped), under its own entity type: a phone match that runs into a card stays a phone
//!    up to where the card starts.
//!
//! Rank: higher score, then longer, then earlier, then the detector listed first.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::detect::Finding;

/// Better-ranked first.
fn rank(a: &(Finding, usize), b: &(Finding, usize)) -> Ordering {
    let ((a, pa), (b, pb)) = (a, b);
    b.score
        .total_cmp(&a.score)
        .then((b.end - b.start).cmp(&(a.end - a.start)))
        .then(a.start.cmp(&b.start))
        .then(pa.cmp(pb))
}

/// `[start, end)` without surrounding whitespace, if anything alphanumeric is left.
fn trimmed(hay: &[u8], start: usize, end: usize) -> Option<(usize, usize)> {
    let piece = hay.get(start..end)?;
    let lead = piece.iter().take_while(|b| b.is_ascii_whitespace()).count();
    let tail = piece
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_whitespace())
        .count();
    let (s, e) = (start + lead, end.saturating_sub(tail).max(start + lead));
    // Any byte that is not ASCII punctuation or space counts (non-ASCII letters included).
    let meaningful = hay[s..e]
        .iter()
        .any(|b| !b.is_ascii_punctuation() && !b.is_ascii_whitespace());
    meaningful.then_some((s, e))
}

/// Resolve caller-supplied findings (byte spans in `hay`) under the same rules; earlier entries
/// win exact ties. Spans that are empty or reach past `hay` are ignored.
pub fn resolve_overlaps(hay: &[u8], findings: &[Finding]) -> Vec<Finding> {
    let candidates = findings
        .iter()
        .filter(|f| f.start < f.end && f.end <= hay.len())
        .cloned()
        .zip(0..)
        .collect();
    resolve(candidates, hay)
}

pub(crate) fn resolve(mut candidates: Vec<(Finding, usize)>, hay: &[u8]) -> Vec<Finding> {
    // Start ascending, end descending, best rank first among identical spans: anything whose end
    // does not pass the furthest end so far is contained in an earlier candidate.
    candidates.sort_by(|a, b| {
        a.0.start
            .cmp(&b.0.start)
            .then(b.0.end.cmp(&a.0.end))
            .then_with(|| rank(a, b))
    });
    let mut furthest = 0;
    candidates.retain(|(f, _)| {
        let outside = f.end > furthest;
        furthest = furthest.max(f.end);
        outside
    });
    // Nothing left overlaps (the usual case): ranking would keep every candidate as it is.
    let nonempty = candidates.iter().all(|(f, _)| f.start < f.end);
    if nonempty && candidates.windows(2).all(|w| w[0].0.end <= w[1].0.start) {
        return candidates.into_iter().map(|(f, _)| f).collect();
    }
    candidates.sort_by(rank);
    // Taken spans keyed by start; they never overlap each other.
    let mut taken: BTreeMap<usize, Finding> = BTreeMap::new();
    for (f, _) in candidates {
        // The gaps between taken spans inside [f.start, f.end).
        let mut gaps = Vec::new();
        let mut cursor = f.start;
        let before = taken
            .range(..f.start)
            .next_back()
            .filter(|(_, t)| t.end > f.start)
            .map(|(_, t)| t.end);
        if let Some(end) = before {
            cursor = end;
        }
        for (_, t) in taken.range(f.start..f.end) {
            if t.start > cursor {
                gaps.push((cursor, t.start));
            }
            cursor = cursor.max(t.end);
        }
        if cursor < f.end {
            gaps.push((cursor, f.end));
        }
        let whole = gaps == [(f.start, f.end)];
        for (s, e) in gaps {
            // Only leftovers are trimmed: an untouched candidate is kept exactly.
            let piece = if whole {
                Some((s, e))
            } else {
                trimmed(hay, s, e)
            };
            if let Some((s, e)) = piece {
                taken.insert(
                    s,
                    Finding {
                        start: s,
                        end: e,
                        ..f.clone()
                    },
                );
            }
        }
    }
    taken.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const HAY: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

    fn f(entity: &str, start: usize, end: usize, score: f64) -> Finding {
        Finding {
            entity: Arc::from(entity),
            start,
            end,
            score,
        }
    }

    #[test]
    fn a_contained_candidate_never_shrinks_coverage() {
        let out = resolve(
            vec![
                (f("URL_CREDENTIALS", 12, 28, 0.95), 0),
                (f("PERSON", 12, 17, 1.0), 9),
            ],
            HAY,
        );
        assert_eq!(out, vec![f("URL_CREDENTIALS", 12, 28, 0.95)]);
    }

    #[test]
    fn identical_spans_keep_the_best_ranked() {
        let out = resolve(vec![(f("B", 0, 5, 0.5), 0), (f("A", 0, 5, 0.9), 1)], HAY);
        assert_eq!(out, vec![f("A", 0, 5, 0.9)]);
        let tie = resolve(
            vec![(f("LATER", 0, 5, 0.9), 3), (f("FIRST", 0, 5, 0.9), 1)],
            HAY,
        );
        assert_eq!(tie, vec![f("FIRST", 0, 5, 0.9)]);
    }

    #[test]
    fn partial_overlaps_keep_their_uncovered_parts_and_names() {
        let out = resolve(
            vec![
                (f("LOW", 0, 10, 0.5), 0),
                (f("HIGH", 5, 12, 0.9), 1),
                (f("MID", 11, 14, 0.7), 2),
            ],
            HAY,
        );
        assert_eq!(
            out,
            vec![
                f("LOW", 0, 5, 0.5),
                f("HIGH", 5, 12, 0.9),
                f("MID", 12, 14, 0.7)
            ]
        );
    }

    #[test]
    fn leftovers_are_trimmed_and_punctuation_only_ones_dropped() {
        // A phone match (p) that runs four digits into a card (c) after it.
        let hay = b"ppppppppppppppppp cccccccccccccc";
        let out = resolve(
            vec![(f("PHONE", 0, 22, 0.75), 0), (f("CARD", 18, 32, 1.0), 1)],
            hay,
        );
        assert_eq!(out, vec![f("PHONE", 0, 17, 0.75), f("CARD", 18, 32, 1.0)]);
        let dashes = resolve(
            vec![(f("A", 0, 3, 0.5), 0), (f("B", 2, 4, 0.9), 1)],
            b"- 12",
        );
        assert_eq!(dashes, vec![f("B", 2, 4, 0.9)]);
        // An untouched candidate is never trimmed, even if it is all punctuation.
        let rule = resolve(vec![(f("SEP", 0, 3, 0.5), 0)], b"---");
        assert_eq!(rule, vec![f("SEP", 0, 3, 0.5)]);
    }

    #[test]
    fn disjoint_and_touching_spans_all_kept_in_order() {
        let out = resolve(
            vec![
                (f("X", 10, 12, 0.5), 0),
                (f("X", 0, 3, 0.5), 1),
                (f("X", 3, 5, 0.5), 2),
            ],
            HAY,
        );
        assert_eq!(
            out,
            vec![f("X", 0, 3, 0.5), f("X", 3, 5, 0.5), f("X", 10, 12, 0.5)]
        );
    }
}
