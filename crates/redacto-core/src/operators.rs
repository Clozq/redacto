//! Operators turn each finding into its replacement (Presidio's anonymizer operators, plus
//! `pseudonym` and `synthetic`).

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value;

use crate::detect::Finding;
use crate::pseudonym::{lower_hex, normalize, Domain, Key};
use crate::session::Session;

/// What to do with one finding.
#[derive(Debug, Clone, PartialEq)]
pub enum Operator {
    /// `new_value`, or `<ENTITY_TYPE>` when absent.
    Replace { new_value: Option<String> },
    /// Remove the text.
    Redact,
    /// Replace `chars_to_mask` characters (from the start, or the end) with `masking_char`.
    Mask {
        masking_char: char,
        chars_to_mask: usize,
        from_end: bool,
    },
    /// Keyed BLAKE3 of the normalized value, 64 lowercase hex.
    Hash,
    /// Stable token, e.g. `<EMAIL_ADDRESS_7F3A2C1B>`.
    Pseudonym,
    /// Format-preserving fake in a reserved range, else the pseudonym.
    Synthetic,
    /// Leave the text as it is (still reported).
    Keep,
}

impl Operator {
    pub fn name(&self) -> &'static str {
        match self {
            Operator::Replace { .. } => "replace",
            Operator::Redact => "redact",
            Operator::Mask { .. } => "mask",
            Operator::Hash => "hash",
            Operator::Pseudonym => "pseudonym",
            Operator::Synthetic => "synthetic",
            Operator::Keep => "keep",
        }
    }

    /// Parse `{"type": "...", ...params}`. Unknown types or parameters are errors.
    pub fn from_json(v: &Value) -> Result<Operator, String> {
        let obj = v
            .as_object()
            .ok_or("an operator must be an object with a \"type\"")?;
        let kind = obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or("operator is missing \"type\"")?;
        let allowed: &[&str] = match kind {
            "replace" => &["type", "new_value"],
            "mask" => &["type", "masking_char", "chars_to_mask", "from_end"],
            "redact" | "hash" | "pseudonym" | "synthetic" | "keep" => &["type"],
            other => {
                return Err(format!(
                    "unknown operator type {other:?} (replace, redact, mask, hash, pseudonym, synthetic, keep)"
                ))
            }
        };
        if let Some(extra) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(format!("operator {kind:?} has no parameter {extra:?}"));
        }
        Ok(match kind {
            "replace" => Operator::Replace {
                new_value: match obj.get("new_value") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(_) => return Err("replace: new_value must be a string".into()),
                },
            },
            "mask" => {
                let masking_char = match obj.get("masking_char") {
                    None => '*',
                    Some(Value::String(s)) if s.chars().count() == 1 => {
                        s.chars().next().unwrap_or('*')
                    }
                    Some(_) => return Err("mask: masking_char must be one character".into()),
                };
                let chars_to_mask = match obj.get("chars_to_mask") {
                    None => usize::MAX,
                    Some(n) => crate::config::whole(n)
                        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
                        .ok_or("mask: chars_to_mask must be a non-negative integer")?,
                };
                let from_end = match obj.get("from_end") {
                    None => false,
                    Some(b) => b.as_bool().ok_or("mask: from_end must be true or false")?,
                };
                Operator::Mask {
                    masking_char,
                    chars_to_mask,
                    from_end,
                }
            }
            "redact" => Operator::Redact,
            "hash" => Operator::Hash,
            "pseudonym" => Operator::Pseudonym,
            "synthetic" => Operator::Synthetic,
            _ => Operator::Keep,
        })
    }
}

/// The operator per entity type, with a default for the rest.
#[derive(Debug, Clone, PartialEq)]
pub struct Operators {
    pub default: Operator,
    pub per_entity: HashMap<String, Operator>,
}

impl Default for Operators {
    fn default() -> Self {
        Operators {
            default: Operator::Replace { new_value: None },
            per_entity: HashMap::new(),
        }
    }
}

impl Operators {
    /// Parse `{"DEFAULT": {...}, "EMAIL_ADDRESS": {...}, ...}`; errors name the entity.
    pub fn from_json(v: &Value) -> Result<Operators, String> {
        Operators::default().overlay(v)
    }

    /// These operators with `v`'s entries laid over them (per entity; `DEFAULT` replaces the
    /// default only when `v` names it).
    pub fn overlay(&self, v: &Value) -> Result<Operators, String> {
        let obj = v
            .as_object()
            .ok_or("operators must be an object keyed by entity type")?;
        let mut ops = self.clone();
        for (entity, spec) in obj {
            let op = Operator::from_json(spec).map_err(|e| format!("{entity}: {e}"))?;
            if entity == "DEFAULT" {
                ops.default = op;
            } else {
                ops.per_entity.insert(entity.clone(), op);
            }
        }
        Ok(ops)
    }

    /// Entity names that have their own operator (`DEFAULT` excluded), sorted.
    pub fn entities(&self) -> Vec<String> {
        let mut names: Vec<String> = self.per_entity.keys().cloned().collect();
        names.sort();
        names
    }

    pub fn for_entity(&self, entity: &str) -> &Operator {
        self.per_entity.get(entity).unwrap_or(&self.default)
    }

    /// True when some operator needs the session key.
    pub fn needs_key(&self) -> bool {
        std::iter::once(&self.default)
            .chain(self.per_entity.values())
            .any(|o| {
                matches!(
                    o,
                    Operator::Hash | Operator::Pseudonym | Operator::Synthetic
                )
            })
    }
}

/// One replacement: byte span in the new text, entity type, new text, operator name.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub start: usize,
    pub end: usize,
    pub entity: Arc<str>,
    pub text: String,
    pub operator: &'static str,
}

/// The new text and every replacement made in it.
#[derive(Debug, Clone, PartialEq)]
pub struct Redacted {
    pub text: String,
    pub items: Vec<Item>,
}

fn mask(value: &str, masking_char: char, n: usize, from_end: bool) -> String {
    let len = value.chars().count();
    let n = n.min(len);
    value
        .chars()
        .enumerate()
        .map(|(i, c)| {
            let masked = if from_end { i >= len - n } else { i < n };
            if masked {
                masking_char
            } else {
                c
            }
        })
        .collect()
}

fn floor_boundary(text: &str, mut i: usize) -> usize {
    i = i.min(text.len());
    while !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_boundary(text: &str, mut i: usize) -> usize {
    i = i.min(text.len());
    while !text.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Replace every finding (sorted, non-overlapping, byte offsets into `text`).
pub fn redact(
    text: &str,
    findings: &[Finding],
    ops: &Operators,
    session: &mut Session,
) -> Redacted {
    redact_with(text, findings, ops, session, &[])
}

/// Key-only work for one finding, done ahead (in parallel) by `redact_batch`.
enum Prepared {
    None,
    /// A pseudonym's normalized value and digest.
    Pseudonym(String, [u8; 32]),
    /// A hash operator's final text.
    Hash(String),
}

/// The value spans `redact` replaces, in order (finding index, start, end).
fn value_spans<'a>(
    text: &'a str,
    findings: &'a [Finding],
) -> impl Iterator<Item = (usize, usize, usize)> + 'a {
    let mut last = 0;
    findings.iter().enumerate().filter_map(move |(j, f)| {
        let start = floor_boundary(text, f.start).max(last);
        let end = ceil_boundary(text, f.end);
        if end <= start {
            return None;
        }
        last = end;
        Some((j, start, end))
    })
}

fn prepare(text: &str, findings: &[Finding], ops: &Operators, key: &Key) -> Vec<Prepared> {
    let mut out: Vec<Prepared> = findings.iter().map(|_| Prepared::None).collect();
    for (j, start, end) in value_spans(text, findings) {
        let f = &findings[j];
        let value = &text[start..end];
        out[j] = match ops.for_entity(&f.entity) {
            Operator::Pseudonym => {
                let normalized = normalize(&f.entity, value);
                let digest = key.digest(Domain::Pseudonym, &f.entity, &normalized, 0);
                Prepared::Pseudonym(normalized, digest)
            }
            Operator::Hash => Prepared::Hash(lower_hex(&key.digest(
                Domain::Hash,
                &f.entity,
                &normalize(&f.entity, value),
                0,
            ))),
            _ => Prepared::None,
        };
    }
    out
}

/// `redact` over many texts with one session, in order: the same results as calling `redact`
/// on each. The key-only work (normalizing, hashing) runs on up to `threads` threads; only the
/// session's bookkeeping runs in sequence.
pub fn redact_batch(
    texts: &[&str],
    found: &[Vec<Finding>],
    ops: &Operators,
    session: &mut Session,
    threads: usize,
) -> Vec<Redacted> {
    use rayon::prelude::*;
    let key = session.key().clone();
    let one = |(text, f): (&&str, &Vec<Finding>)| prepare(text, f, ops, &key);
    let prepared: Vec<Vec<Prepared>> = match crate::detect::pool(threads) {
        Some(pool) if texts.len() > 1 => {
            pool.install(|| texts.par_iter().zip(found.par_iter()).map(one).collect())
        }
        _ => texts.iter().zip(found).map(one).collect(),
    };
    texts
        .iter()
        .zip(found)
        .zip(&prepared)
        .map(|((text, f), p)| redact_with(text, f, ops, session, p))
        .collect()
}

fn redact_with(
    text: &str,
    findings: &[Finding],
    ops: &Operators,
    session: &mut Session,
    prepared: &[Prepared],
) -> Redacted {
    let mut out = String::with_capacity(text.len());
    let mut items = Vec::with_capacity(findings.len());
    let mut last = 0;
    for (j, start, end) in value_spans(text, findings) {
        let f = &findings[j];
        let value = &text[start..end];
        let op = ops.for_entity(&f.entity);
        let new = match (op, prepared.get(j)) {
            (Operator::Pseudonym, Some(Prepared::Pseudonym(n, d))) => {
                session.pseudonym_prepared(&f.entity, value, n.clone(), d)
            }
            (Operator::Hash, Some(Prepared::Hash(h))) => h.clone(),
            _ => match op {
                Operator::Replace { new_value: Some(v) } => v.clone(),
                Operator::Replace { new_value: None } => format!("<{}>", f.entity),
                Operator::Redact => String::new(),
                Operator::Mask {
                    masking_char,
                    chars_to_mask,
                    from_end,
                } => mask(value, *masking_char, *chars_to_mask, *from_end),
                Operator::Hash => lower_hex(&session.key().digest(
                    Domain::Hash,
                    &f.entity,
                    &normalize(&f.entity, value),
                    0,
                )),
                Operator::Pseudonym => session.pseudonym(&f.entity, value),
                Operator::Synthetic => session.synthetic(&f.entity, value),
                Operator::Keep => value.to_string(),
            },
        };
        out.push_str(&text[last..start]);
        let at = out.len();
        out.push_str(&new);
        items.push(Item {
            start: at,
            end: out.len(),
            entity: f.entity.clone(),
            text: new,
            operator: op.name(),
        });
        last = end;
    }
    out.push_str(&text[last..]);
    Redacted { text: out, items }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mask_counts_characters() {
        assert_eq!(mask("héllo", '*', 2, false), "**llo");
        assert_eq!(mask("héllo", '#', 3, true), "hé###");
        assert_eq!(mask("ab", '*', 99, false), "**");
    }

    #[test]
    fn parse_errors_name_the_problem() {
        let e =
            Operators::from_json(&json!({"EMAIL_ADDRESS": {"type": "scramble"}})).expect_err("bad");
        assert!(e.contains("EMAIL_ADDRESS") && e.contains("scramble"), "{e}");
        let e = Operator::from_json(&json!({"type": "mask", "chars": 3})).expect_err("bad");
        assert!(e.contains("chars"), "{e}");
        let ok = Operators::from_json(&json!({"DEFAULT": {"type": "pseudonym"}})).expect("ok");
        assert_eq!(ok.default, Operator::Pseudonym);
        assert!(ok.needs_key());
    }
}
