//! Overlap resolution: one finding per span. Higher score wins, then longer, then earlier,
//! then the detector listed first.

use std::collections::BTreeMap;

use crate::detect::Finding;

pub(crate) fn resolve(mut candidates: Vec<(Finding, usize)>) -> Vec<Finding> {
    candidates.sort_by(|(a, pa), (b, pb)| {
        b.score
            .total_cmp(&a.score)
            .then((b.end - b.start).cmp(&(a.end - a.start)))
            .then(a.start.cmp(&b.start))
            .then(pa.cmp(pb))
    });
    // Chosen spans keyed by start; they never overlap each other.
    let mut chosen: BTreeMap<usize, Finding> = BTreeMap::new();
    for (f, _) in candidates {
        let clash_before = chosen
            .range(..=f.start)
            .next_back()
            .is_some_and(|(_, c)| c.end > f.start);
        let clash_after = chosen.range(f.start..f.end).next().is_some();
        if !clash_before && !clash_after {
            chosen.insert(f.start, f);
        }
    }
    chosen.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn f(start: usize, end: usize, score: f64) -> Finding {
        Finding {
            entity: Arc::from("X"),
            start,
            end,
            score,
        }
    }

    #[test]
    fn higher_score_wins_then_longer() {
        let out = resolve(vec![
            (f(0, 10, 0.5), 0),
            (f(2, 6, 0.9), 1),
            (f(5, 12, 0.9), 2),
        ]);
        assert_eq!(out, vec![f(5, 12, 0.9)]);
    }

    #[test]
    fn disjoint_spans_all_kept_in_order() {
        let out = resolve(vec![
            (f(10, 12, 0.5), 0),
            (f(0, 3, 0.5), 1),
            (f(3, 5, 0.5), 2),
        ]);
        assert_eq!(out, vec![f(0, 3, 0.5), f(3, 5, 0.5), f(10, 12, 0.5)]);
    }
}
