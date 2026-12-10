//! Engine: an analyzer plus the operators and token style one config chose.
//!
//! The config is JSON-shaped (the Python package also reads YAML into the same shape). Every
//! mistake fails here, at load, with the rule or dictionary named: unknown keys, bad regexes,
//! look-around, patterns that can match empty text, unknown entities or operators.

use regex_automata::meta;
use regex_automata::util::syntax;
use serde_json::{Map, Value};

use crate::detect::{rule_detector, Allow, Analyzer, ENTITIES};
use crate::dictionary::Dictionary;
use crate::operators::Operators;
use crate::pseudonym::TokenStyle;

/// Entity types that only arrive as caller spans unless a config says otherwise.
pub const DEFAULT_EXTERNAL_ENTITIES: &[&str] =
    &["PERSON", "LOCATION", "ORGANIZATION", "NRP", "DATE_TIME"];

const DEFAULT_SCORE: f64 = 0.85;
const TOP_KEYS: &[&str] = &[
    "version",
    "rules",
    "dictionaries",
    "allow",
    "disable",
    "external_entities",
    "operators",
    "token",
];
const RULE_KEYS: &[&str] = &[
    "name",
    "entity",
    "pattern",
    "score",
    "group",
    "ignore_case",
    "max_length",
];
/// Longest match a rule reports unless it says otherwise (bytes); bounds the work per match.
pub const DEFAULT_RULE_MAX_LENGTH: usize = 512;
const RULE_MAX_LENGTH_LIMIT: usize = 1 << 20;
const DICTIONARY_KEYS: &[&str] = &["name", "entity", "terms", "score", "ignore_case"];
const TOKEN_KEYS: &[&str] = &["format", "hash_length"];

/// What one config builds; shared freely across threads.
pub struct Engine {
    pub analyzer: Analyzer,
    pub operators: Operators,
    pub style: TokenStyle,
    external: Vec<String>,
}

impl Engine {
    /// Built-in detectors, default operators and token style.
    pub fn builtin() -> Engine {
        Engine {
            analyzer: Analyzer::builtin(),
            operators: Operators::default(),
            style: TokenStyle::default(),
            external: DEFAULT_EXTERNAL_ENTITIES
                .iter()
                .map(|e| e.to_string())
                .collect(),
        }
    }

    /// Build from a config object; the error names what is wrong and where.
    pub fn from_json(v: &Value) -> Result<Engine, String> {
        let top = v.as_object().ok_or("config must be an object")?;
        keys_ok(top, TOP_KEYS, "config")?;
        if let Some(version) = top.get("version") {
            if whole(version) != Some(1) {
                return Err(format!(
                    "config: unsupported version {version} (expected 1)"
                ));
            }
        }
        let disable = names(top, "disable", "config")?;
        for d in &disable {
            if !ENTITIES.contains(&d.as_str()) {
                return Err(format!("disable: unknown built-in entity type '{d}'"));
            }
        }
        let mut detectors = Analyzer::builtin_detectors(&disable);
        let mut seen = Vec::new();
        for (i, r) in list(top, "rules")?.iter().enumerate() {
            let (name, obj) = named(r, "rules", i, &seen)?;
            let what = format!("rule '{name}'");
            keys_ok(obj, RULE_KEYS, &what)?;
            let entity = entity_name(obj, &what)?;
            let pattern = text(obj, "pattern", &what)?;
            let score = score(obj, &what)?;
            let ignore_case = flag(obj, "ignore_case", false, &what)?;
            let group = match obj.get("group") {
                None => 0,
                Some(g) => whole(g)
                    .and_then(|g| usize::try_from(g).ok())
                    .ok_or(format!("{what}: group must be a whole number"))?,
            };
            let max_length = match obj.get("max_length") {
                None => DEFAULT_RULE_MAX_LENGTH,
                Some(m) => whole(m)
                    .and_then(|m| usize::try_from(m).ok())
                    .filter(|m| (1..=RULE_MAX_LENGTH_LIMIT).contains(m))
                    .ok_or(format!(
                        "{what}: max_length must be a whole number from 1 to {RULE_MAX_LENGTH_LIMIT}"
                    ))?,
            };
            let (regex, longest) = compile_rule(pattern, ignore_case, group, &what)?;
            let window = longest.map_or(max_length, |l| l.min(max_length));
            detectors.push(rule_detector(&entity, regex, pattern, group, score, window));
            seen.push(name);
        }
        let mut dictionaries = Vec::new();
        for (i, d) in list(top, "dictionaries")?.iter().enumerate() {
            let (name, obj) = named(d, "dictionaries", i, &seen)?;
            let what = format!("dictionary '{name}'");
            keys_ok(obj, DICTIONARY_KEYS, &what)?;
            let entity = entity_name(obj, &what)?;
            let terms = names(obj, "terms", &what)?;
            let ignore_case = flag(obj, "ignore_case", true, &what)?;
            let dict = Dictionary::new(&entity, &terms, ignore_case, score(obj, &what)?)
                .map_err(|e| format!("{what}: {e}"))?;
            dictionaries.push(dict);
            seen.push(name);
        }
        let external = match top.get("external_entities") {
            None => Engine::builtin().external,
            Some(_) => {
                let list = names(top, "external_entities", "config")?;
                for e in &list {
                    check_entity(e, "external_entities")?;
                }
                list
            }
        };
        let style = match top.get("token") {
            None => TokenStyle::default(),
            Some(t) => {
                let obj = t.as_object().ok_or("token must be an object")?;
                keys_ok(obj, TOKEN_KEYS, "token")?;
                let mut style = TokenStyle::default();
                if let Some(f) = obj.get("format") {
                    style.format = f.as_str().ok_or("token: format must be text")?.to_string();
                }
                if let Some(h) = obj.get("hash_length") {
                    style.hash_length = whole(h)
                        .and_then(|h| usize::try_from(h).ok())
                        .ok_or("token: hash_length must be a whole number")?;
                }
                style.validate().map_err(|e| format!("token: {e}"))?;
                style
            }
        };
        let allow_values = names(top, "allow", "config")?;
        let mut entities: Vec<String> = Vec::new();
        let reported = detectors.iter().map(|d| &*d.entity);
        for e in reported
            .chain(dictionaries.iter().map(|d| &*d.entity))
            .chain(external.iter().map(String::as_str))
        {
            if !entities.iter().any(|x| x == e) {
                entities.push(e.to_string());
            }
        }
        let allow = Allow::new(allow_values, &entities);
        let mut engine = Engine {
            analyzer: Analyzer::from_parts(detectors, dictionaries, allow),
            operators: Operators::default(),
            style,
            external,
        };
        if let Some(ops) = top.get("operators") {
            let ops = Operators::from_json(ops).map_err(|e| format!("operators: {e}"))?;
            engine.check_operators(&ops)?;
            engine.operators = ops;
        }
        Ok(engine)
    }

    /// Entity types this engine knows: what its analyzer reports, then the external ones.
    pub fn entities(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .analyzer
            .entities()
            .iter()
            .map(|e| e.to_string())
            .collect();
        for e in &self.external {
            if !out.contains(e) {
                out.push(e.clone());
            }
        }
        out
    }

    /// Names in `wanted` this engine does not know (callers should refuse them).
    pub fn unknown_entities(&self, wanted: &[String]) -> Vec<String> {
        let known = self.entities();
        wanted
            .iter()
            .filter(|w| !known.contains(w))
            .cloned()
            .collect()
    }

    /// Refuse operators for entity types this engine never reports: a misspelt key would
    /// silently leave that entity on the default operator.
    pub fn check_operators(&self, ops: &Operators) -> Result<(), String> {
        let unknown = self.unknown_entities(&ops.entities());
        if unknown.is_empty() {
            Ok(())
        } else {
            Err(format!("unknown entity types in operators: {unknown:?}"))
        }
    }
}

/// A whole number, written `3` or `3.0` (JSON Schema's `integer` accepts both).
pub(crate) fn whole(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| {
        v.as_f64()
            .filter(|f| f.fract() == 0.0 && *f >= 0.0 && *f <= u64::MAX as f64)
            .map(|f| f as u64)
    })
}

fn keys_ok(obj: &Map<String, Value>, allowed: &[&str], what: &str) -> Result<(), String> {
    match obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        None => Ok(()),
        Some(k) => Err(format!(
            "{what}: unknown key '{k}' (expected one of: {})",
            allowed.join(", ")
        )),
    }
}

fn list<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a [Value], String> {
    match obj.get(key) {
        None => Ok(&[]),
        Some(v) => v
            .as_array()
            .map(Vec::as_slice)
            .ok_or(format!("{key} must be a list")),
    }
}

/// A list of strings (absent: empty).
fn names(obj: &Map<String, Value>, key: &str, what: &str) -> Result<Vec<String>, String> {
    list(obj, key)
        .map_err(|e| format!("{what}: {e}"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or(format!("{what}: every item of {key} must be text"))
        })
        .collect()
}

/// The `i`-th entry of `section`: an object with a unique, non-empty `name`.
fn named<'a>(
    v: &'a Value,
    section: &str,
    i: usize,
    seen: &[String],
) -> Result<(String, &'a Map<String, Value>), String> {
    let obj = v
        .as_object()
        .ok_or(format!("{section}[{i}] must be an object"))?;
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|n| !n.trim().is_empty())
        .ok_or(format!("{section}[{i}] needs a non-empty name"))?
        .to_string();
    if seen.contains(&name) {
        return Err(format!("{section}[{i}]: name '{name}' is used twice"));
    }
    Ok((name, obj))
}

fn text<'a>(obj: &'a Map<String, Value>, key: &str, what: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or(format!("{what}: {key} is required and must be text"))
}

fn flag(obj: &Map<String, Value>, key: &str, default: bool, what: &str) -> Result<bool, String> {
    match obj.get(key) {
        None => Ok(default),
        Some(v) => v
            .as_bool()
            .ok_or(format!("{what}: {key} must be true or false")),
    }
}

fn score(obj: &Map<String, Value>, what: &str) -> Result<f64, String> {
    match obj.get("score") {
        None => Ok(DEFAULT_SCORE),
        Some(v) => v
            .as_f64()
            .filter(|s| (0.0..=1.0).contains(s))
            .ok_or(format!("{what}: score must be a number from 0 to 1")),
    }
}

/// Entity names look like Presidio's: `CUSTOMER_ID`.
fn check_entity(e: &str, what: &str) -> Result<(), String> {
    let mut chars = e.chars();
    let ok = chars.next().is_some_and(|c| c.is_ascii_uppercase())
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && e != "DEFAULT";
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{what}: entity '{e}' must be upper case letters, digits and _ (like CUSTOMER_ID)"
        ))
    }
}

fn entity_name(obj: &Map<String, Value>, what: &str) -> Result<String, String> {
    let e = text(obj, "entity", what)?;
    check_entity(e, what)?;
    Ok(e.to_string())
}

/// Compile a caller's rule: Unicode on, UTF-8 only (a match never splits a character), never
/// empty, no look-around, `group` must exist. Also returns the pattern's longest match in
/// bytes, when it has one.
fn compile_rule(
    pattern: &str,
    ignore_case: bool,
    group: usize,
    what: &str,
) -> Result<(meta::Regex, Option<usize>), String> {
    let config = syntax::Config::new()
        .unicode(true)
        .utf8(true)
        .case_insensitive(ignore_case);
    let hir = syntax::parse_with(pattern, &config).map_err(|e| {
        let e = e.to_string();
        if e.contains("look-around") {
            format!(
                "{what}: look-around ((?=, (?!, (?<=, (?<!) is not supported; rules use Rust \
                 regex syntax, which never backtracks and has no look-around"
            )
        } else {
            format!("{what}: invalid pattern: {e}")
        }
    })?;
    match hir.properties().minimum_len() {
        Some(0) => return Err(format!("{what}: pattern can match empty text")),
        None => return Err(format!("{what}: pattern can never match")),
        Some(_) => {}
    }
    let groups = hir.properties().explicit_captures_len();
    if group > groups {
        return Err(format!(
            "{what}: group {group} does not exist (the pattern has {groups})"
        ));
    }
    let longest = hir.properties().maximum_len();
    let regex = meta::Regex::builder()
        .syntax(config)
        .build(pattern)
        .map_err(|e| format!("{what}: {e}"))?;
    Ok((regex, longest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{AnalyzeOptions, Finding};
    use serde_json::json;
    use std::sync::Arc;
    use std::time::Instant;

    fn engine(v: Value) -> Engine {
        Engine::from_json(&v).expect("config loads")
    }

    fn error(v: Value) -> String {
        match Engine::from_json(&v) {
            Ok(_) => panic!("config should fail: {v}"),
            Err(e) => e,
        }
    }

    fn found(e: &Engine, text: &str) -> Vec<(String, String)> {
        e.analyzer
            .analyze(text.as_bytes(), &AnalyzeOptions::default())
            .iter()
            .map(|f| (f.entity.to_string(), text[f.start..f.end].to_string()))
            .collect()
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn rule_finds_customer_ids_next_to_builtins() {
        let e = engine(json!({"version": 1, "rules": [
            {"name": "customer id", "entity": "CUSTOMER_ID", "pattern": r"\bCUST-\d{6}\b"}
        ]}));
        assert_eq!(
            found(&e, "CUST-123456 and CUST-1234567, mail jane@example.com"),
            pairs(&[
                ("CUSTOMER_ID", "CUST-123456"),
                ("EMAIL_ADDRESS", "jane@example.com")
            ])
        );
        assert!(e.entities().contains(&"CUSTOMER_ID".to_string()));
    }

    #[test]
    fn rule_group_and_case_and_unicode() {
        let e = engine(json!({"rules": [{
            "name": "ticket", "entity": "TICKET", "pattern": r"tické?t[ =#]+(\d{4,})",
            "group": 1, "ignore_case": true, "score": 0.6
        }]}));
        assert_eq!(
            found(&e, "Ünïcode TICKÉT #20261"),
            pairs(&[("TICKET", "20261")])
        );
    }

    #[test]
    fn mistakes_fail_at_load_naming_the_rule() {
        let rule = |pattern: &str| json!({"rules": [{"name": "r1", "entity": "X_ID", "pattern": pattern}]});
        assert!(error(rule("(")).starts_with("rule 'r1': invalid pattern"));
        assert!(error(rule(r"(?<=id )\d+")).contains("look-around"));
        assert!(error(rule(r"\d*")).contains("can match empty"));
        assert!(error(rule(r"[^\s\S]")).contains("never match"));
        let e = error(json!({"rules": [{"name": "r1", "entity": "X", "pattern": "x", "grup": 1}]}));
        assert!(e.contains("rule 'r1': unknown key 'grup'"), "{e}");
        let e =
            error(json!({"rules": [{"name": "r1", "entity": "X", "pattern": "x", "group": 2}]}));
        assert!(e.contains("group 2 does not exist"), "{e}");
        let e = error(json!({"rules": [{"name": "r1", "entity": "x_id", "pattern": "x"}]}));
        assert!(e.contains("upper case"), "{e}");
        let e =
            error(json!({"rules": [{"name": "r1", "entity": "X", "pattern": "x", "score": 2}]}));
        assert!(e.contains("score"), "{e}");
        let e = error(json!({"rules": [
            {"name": "r1", "entity": "X", "pattern": "x"},
            {"name": "r1", "entity": "Y", "pattern": "y"}
        ]}));
        assert!(e.contains("used twice"), "{e}");
        assert!(error(json!({"rule": []})).contains("unknown key 'rule'"));
        assert!(error(json!({"version": 2})).contains("version"));
        assert!(error(json!({"disable": ["EMAIL"]})).contains("'EMAIL'"));
        let e = error(json!({"operators": {"EMAIL_ADDRESS": {"type": "scramble"}}}));
        assert!(e.contains("scramble"), "{e}");
        let e = error(json!({"operators": {"CREDIT_CARDS": {"type": "redact"}}}));
        assert!(e.contains("CREDIT_CARDS"), "{e}");
        assert!(error(json!({"token": {"hash_length": 2}})).starts_with("token:"));
        let e = error(json!({"dictionaries": [{"name": "d", "entity": "PERSON", "terms": [" "]}]}));
        assert!(e.starts_with("dictionary 'd'"), "{e}");
    }

    #[test]
    fn disable_and_operators_for_known_entities() {
        let e = engine(json!({
            "disable": ["IP_ADDRESS"],
            "rules": [{"name": "c", "entity": "CUSTOMER_ID", "pattern": r"CUST-\d+"}],
            "operators": {"DEFAULT": {"type": "redact"}, "CUSTOMER_ID": {"type": "hash"}, "PERSON": {"type": "pseudonym"}}
        }));
        assert_eq!(found(&e, "ip 203.0.113.9"), pairs(&[]));
        assert!(!e.entities().contains(&"IP_ADDRESS".to_string()));
        assert_eq!(e.operators.for_entity("CUSTOMER_ID").name(), "hash");
        // External entities replace the defaults: PERSON is then unknown.
        let err = error(
            json!({"external_entities": ["CASE_NAME"], "operators": {"PERSON": {"type": "redact"}}}),
        );
        assert!(err.contains("PERSON"), "{err}");
    }

    #[test]
    fn allow_list_compares_normalized_values_per_entity() {
        let e = engine(json!({"allow": ["Support@Example.com", "+1 212 555 0100"]}));
        assert_eq!(
            found(
                &e,
                "support@example.com (212) 555-0100 jane@example.com 212-555-0199"
            ),
            pairs(&[
                ("EMAIL_ADDRESS", "jane@example.com"),
                ("PHONE_NUMBER", "212-555-0199")
            ])
        );
    }

    #[test]
    fn dictionary_terms_and_caller_spans_share_the_overlap_rules() {
        let e = engine(json!({"dictionaries": [
            {"name": "staff", "entity": "PERSON", "terms": ["Ada Lovelace", "Ada"]}
        ], "allow": ["Grace Hopper"]}));
        let text = "Ada Lovelace met Grace Hopper and Alan";
        let span = |s: usize, e: usize, score: f64| Finding {
            entity: Arc::from("PERSON"),
            start: s,
            end: e,
            score,
        };
        let extra = [
            span(17, 29, 0.9),
            span(34, 38, 0.9),
            span(0, 3, 0.95),
            span(5, 99, 1.0),
        ];
        let got: Vec<&str> = e
            .analyzer
            .analyze_with(text.as_bytes(), &AnalyzeOptions::default(), &extra)
            .iter()
            .map(|f| &text[f.start..f.end])
            .collect();
        // "Ada" (0.95 caller span) sits inside the dictionary's "Ada Lovelace": coverage wins,
        // so the surname is never left visible. Grace is allowed; the out-of-range span is ignored.
        assert_eq!(got, ["Ada Lovelace", "Alan"]);
    }

    #[test]
    fn hostile_rules_stay_bounded() {
        // Each of these makes a plain leftmost-first scan quadratic: a preferred branch runs to
        // the end of the input before the fallback matches one byte.
        let cases = [
            ("a+(b*)c?", "a", Some(1)),
            ("a*b|a", "a", None),
            (r"\w+@corp\.example|\d", "1", None),
        ];
        for (pattern, unit, group) in cases {
            let mut rule = json!({"name": "g", "entity": "G", "pattern": pattern});
            if let Some(g) = group {
                rule["group"] = json!(g);
            }
            let e = engine(json!({ "rules": [rule] }));
            let hostile = unit.repeat(200_000);
            let t = Instant::now();
            let _ = found(&e, &hostile);
            assert!(
                t.elapsed().as_secs_f64() < 2.0,
                "{pattern}: {:?}",
                t.elapsed()
            );
        }
    }

    #[test]
    fn long_matches_are_covered_in_max_length_pieces() {
        let e = engine(json!({"rules": [
            {"name": "blob", "entity": "BLOB", "pattern": "[A-Z]{20,}", "max_length": 64}
        ]}));
        let text = format!("x {} y", "Q".repeat(1000));
        let spans = e
            .analyzer
            .analyze(text.as_bytes(), &AnalyzeOptions::default());
        // Pieces are found back to back, so the whole blob is still covered.
        assert_eq!(spans.first().map(|f| f.start), Some(2));
        assert_eq!(spans.last().map(|f| f.end), Some(1002));
        assert!(spans.windows(2).all(|w| w[0].end == w[1].start));
        let bad = json!({"rules": [{"name": "r", "entity": "X", "pattern": "x", "max_length": 0}]});
        assert!(error(bad).contains("max_length"));
    }

    #[test]
    fn whole_numbers_may_be_floats_and_patterns_stay_utf8() {
        engine(json!({"version": 1.0, "token": {"hash_length": 10.0},
            "rules": [{"name": "r", "entity": "X", "pattern": r"\(?=(\d+)", "group": 1.0}]}));
        let split = json!({"rules": [{"name": "r", "entity": "X", "pattern": r"x(?-u:\xA9)"}]});
        assert!(error(split).contains("invalid pattern"));
        let look = json!({"rules": [{"name": "r", "entity": "X", "pattern": r"(?=x)y"}]});
        assert!(error(look).contains("look-around"));
    }

    #[test]
    fn ten_thousand_terms_load_fast() {
        let terms: Vec<String> = (0..10_000).map(|i| format!("Name{i} Surname{i}")).collect();
        let t = Instant::now();
        let e = engine(
            json!({"dictionaries": [{"name": "people", "entity": "PERSON", "terms": terms}]}),
        );
        // 100 ms is the target for optimized builds; unoptimized test builds on shared CI
        // runners get headroom so the check measures the algorithm, not the machine.
        let limit = if cfg!(debug_assertions) { 500 } else { 100 };
        assert!(t.elapsed().as_millis() < limit, "{:?}", t.elapsed());
        assert_eq!(
            found(&e, "hi Name42 Surname42."),
            pairs(&[("PERSON", "Name42 Surname42")])
        );
    }
}
