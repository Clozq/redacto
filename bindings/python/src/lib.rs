//! Thin Python binding: converts types and calls `redacto_core`. No detection logic here.
//!
//! Boundary rules: valid input never raises (unknown entity names and bad operators are invalid:
//! ValueError). Strings with lone surrogates are read with each surrogate as one U+FFFD (one
//! character, three UTF-8 bytes, the same width `surrogatepass` gives it), so character offsets
//! line up with the caller's string. Offsets returned to Python are character offsets. Long calls
//! release the GIL. Keys never appear in reprs or messages.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyInt, PyString};
use redacto_core::{AnalyzeOptions, Engine, Finding, Key, Session, TokenStyle};

/// The text of a Python string, with each lone surrogate code point replaced by one U+FFFD.
/// (UTF-32 keeps code points apart; UTF-16 would join an adjacent high+low pair into one.)
fn text_of<'a>(s: &'a Bound<'_, PyString>) -> PyResult<Cow<'a, str>> {
    match s.to_str() {
        Ok(text) => Ok(Cow::Borrowed(text)),
        Err(_) => {
            let units = s.call_method1("encode", ("utf-32-le", "surrogatepass"))?;
            let bytes: &[u8] = units.extract()?;
            Ok(Cow::Owned(
                bytes
                    .chunks_exact(4)
                    .map(|p| u32::from_le_bytes([p[0], p[1], p[2], p[3]]))
                    .map(|cp| char::from_u32(cp).unwrap_or('\u{FFFD}'))
                    .collect(),
            ))
        }
    }
}

/// A Python int as a byte index: negatives clamp to 0, values past `usize` to `usize::MAX`.
fn index_of(i: &Bound<'_, PyInt>) -> PyResult<usize> {
    match i.extract::<usize>() {
        Ok(v) => Ok(v),
        Err(_) if i.lt(0)? => Ok(0),
        Err(_) => Ok(usize::MAX),
    }
}

fn options(
    engine: &Engine,
    entities: Option<Vec<String>>,
    score_threshold: f64,
) -> PyResult<AnalyzeOptions> {
    if let Some(wanted) = &entities {
        let unknown = engine.unknown_entities(wanted);
        if !unknown.is_empty() {
            return Err(PyValueError::new_err(format!(
                "unknown entity types: {unknown:?}"
            )));
        }
    }
    Ok(AnalyzeOptions {
        entities,
        score_threshold,
    })
}

/// A caller span or finding: `(entity_type, start, end, score)` in characters.
type PySpan = (String, usize, usize, f64);

/// One applied operator: `(start, end, entity_type, new_text, operator)`.
type PyItem = (usize, usize, String, String, String);

/// Caller spans as byte findings. A span outside the text, empty, or of an entity type the
/// engine does not know (detected or `external_entities`) is a ValueError.
fn spans_of(engine: &Engine, text: &str, spans: Option<Vec<PySpan>>) -> PyResult<Vec<Finding>> {
    let Some(spans) = spans else {
        return Ok(Vec::new());
    };
    let names: Vec<String> = spans.iter().map(|s| s.0.clone()).collect();
    let unknown = engine.unknown_entities(&names);
    if !unknown.is_empty() {
        return Err(PyValueError::new_err(format!(
            "extra_spans: unknown entity types {unknown:?} (declare them in external_entities)"
        )));
    }
    let length = text.chars().count();
    for (i, (entity, start, end, score)) in spans.iter().enumerate() {
        if entity.is_empty() || start >= end || *end > length || !(0.0..=1.0).contains(score) {
            return Err(PyValueError::new_err(format!(
                "extra_spans[{i}]: need a non-empty entity type, 0 <= start < end <= {length} \
                 and a score from 0 to 1"
            )));
        }
    }
    let chars: Vec<usize> = spans.iter().flat_map(|s| [s.1, s.2]).collect();
    let bytes = redacto_core::byte_offsets(text, &chars);
    Ok(spans
        .into_iter()
        .zip(bytes.chunks(2))
        .map(|(s, b)| Finding {
            entity: Arc::from(s.0.as_str()),
            start: b[0],
            end: b[1],
            score: s.3,
        })
        .collect())
}

/// Character index of a UTF-8 byte offset in `text` (clamped; never raises).
#[pyfunction]
fn char_offset(text: &Bound<'_, PyString>, byte_index: &Bound<'_, PyInt>) -> PyResult<usize> {
    Ok(redacto_core::char_offset(
        &text_of(text)?,
        index_of(byte_index)?,
    ))
}

/// Built-in entity types.
#[pyfunction]
fn entities() -> Vec<String> {
    redacto_core::ENTITIES
        .iter()
        .map(|e| e.to_string())
        .collect()
}

fn to_python_findings(text: &str, found: &[Finding]) -> Vec<PySpan> {
    let bytes: Vec<usize> = found.iter().flat_map(|f| [f.start, f.end]).collect();
    let chars = redacto_core::char_offsets(text, &bytes);
    found
        .iter()
        .zip(chars.chunks(2))
        .map(|(f, c)| (f.entity.to_string(), c[0], c[1], f.score))
        .collect()
}

/// Resolve caller spans `(entity_type, start, end, score)` (characters) with redacto's overlap
/// rules: contained spans dropped, partial overlaps trimmed to their uncovered parts.
#[pyfunction]
fn resolve(text: &Bound<'_, PyString>, spans: Vec<PySpan>) -> PyResult<Vec<PySpan>> {
    let text = text_of(text)?;
    let length = text.chars().count();
    for (i, (_, start, end, _)) in spans.iter().enumerate() {
        if start >= end || *end > length {
            return Err(PyValueError::new_err(format!(
                "analyzer_results[{i}]: need 0 <= start < end <= {length}"
            )));
        }
    }
    let chars: Vec<usize> = spans.iter().flat_map(|s| [s.1, s.2]).collect();
    let bytes = redacto_core::byte_offsets(&text, &chars);
    let findings: Vec<Finding> = spans
        .iter()
        .zip(bytes.chunks(2))
        .map(|(s, b)| Finding {
            entity: Arc::from(s.0.as_str()),
            start: b[0],
            end: b[1],
            score: s.3,
        })
        .collect();
    let out = redacto_core::resolve_overlaps(text.as_bytes(), &findings);
    Ok(to_python_findings(&text, &out))
}

/// Surrogate bookkeeping: one value keeps one surrogate across calls; collisions are resolved.
#[pyclass(frozen, name = "Session", module = "redacto._core")]
struct PySession {
    inner: Mutex<Session>,
}

#[pymethods]
impl PySession {
    #[new]
    #[pyo3(signature = (key, hash_length=8, token_format=None))]
    fn new(key: &[u8], hash_length: usize, token_format: Option<String>) -> PyResult<Self> {
        let mut style = TokenStyle {
            hash_length,
            ..TokenStyle::default()
        };
        if let Some(f) = token_format {
            style.format = f;
        }
        let session = Session::new(Key::derive(key), style).map_err(PyValueError::new_err)?;
        Ok(PySession {
            inner: Mutex::new(session),
        })
    }

    fn __len__(&self) -> usize {
        self.inner.lock().map_or(0, |s| s.len())
    }

    fn __repr__(&self) -> String {
        format!("Session({} surrogates)", self.__len__())
    }
}

/// An engine built from one config: detectors, dictionaries, allow-list, operators, token style.
/// Immutable and shared freely across threads.
#[pyclass(frozen, name = "Engine", module = "redacto._core")]
struct PyEngine {
    inner: Engine,
}

#[pymethods]
impl PyEngine {
    /// `config_json`: the config object as JSON (None: built-ins and defaults).
    #[new]
    #[pyo3(signature = (config_json=None))]
    fn new(py: Python<'_>, config_json: Option<&str>) -> PyResult<Self> {
        let inner = match config_json {
            None => Engine::builtin(),
            Some(j) => {
                let v: serde_json::Value =
                    serde_json::from_str(j).map_err(|e| PyValueError::new_err(e.to_string()))?;
                py.detach(|| Engine::from_json(&v))
                    .map_err(PyValueError::new_err)?
            }
        };
        Ok(PyEngine { inner })
    }

    /// Entity types this engine knows (detected ones, then external ones).
    fn entities(&self) -> Vec<String> {
        self.inner.entities()
    }

    /// Entity types the analyzer itself can find (no external ones).
    fn detected_entities(&self) -> Vec<String> {
        self.inner
            .analyzer
            .entities()
            .iter()
            .map(|e| e.to_string())
            .collect()
    }

    /// `(token_format, hash_length)` from the config.
    fn token_style(&self) -> (String, usize) {
        (
            self.inner.style.format.clone(),
            self.inner.style.hash_length,
        )
    }

    /// Does any configured operator need a key (hash, pseudonym, synthetic)?
    fn operators_need_key(&self) -> bool {
        self.inner.operators.needs_key()
    }

    /// `(entity_type, start, end, score)` per finding, character offsets, sorted by start.
    #[pyo3(signature = (text, entities=None, score_threshold=0.0, extra_spans=None))]
    fn analyze(
        &self,
        py: Python<'_>,
        text: &Bound<'_, PyString>,
        entities: Option<Vec<String>>,
        score_threshold: f64,
        extra_spans: Option<Vec<PySpan>>,
    ) -> PyResult<Vec<PySpan>> {
        let options = options(&self.inner, entities, score_threshold)?;
        let text = text_of(text)?;
        let extra = spans_of(&self.inner, &text, extra_spans)?;
        let text_ref: &str = &text;
        let found = py.detach(|| {
            self.inner
                .analyzer
                .analyze_with(text_ref.as_bytes(), &options, &extra)
        });
        Ok(to_python_findings(&text, &found))
    }

    /// Redact `text`: `(new_text, [(start, end, entity_type, new_text, operator)])`, character
    /// offsets into the new text. `operators_json` (`{"DEFAULT"|entity: {"type": ...}}`) is laid
    /// over the config's operators per entity.
    #[pyo3(signature = (text, session, operators_json=None, entities=None, score_threshold=0.0, extra_spans=None))]
    #[allow(clippy::too_many_arguments)]
    fn redact(
        &self,
        py: Python<'_>,
        text: &Bound<'_, PyString>,
        session: &PySession,
        operators_json: Option<&str>,
        entities: Option<Vec<String>>,
        score_threshold: f64,
        extra_spans: Option<Vec<PySpan>>,
    ) -> PyResult<(String, Vec<PyItem>)> {
        let options = options(&self.inner, entities, score_threshold)?;
        let overlaid;
        let ops = match operators_json {
            None => &self.inner.operators,
            Some(j) => {
                let v: serde_json::Value =
                    serde_json::from_str(j).map_err(|e| PyValueError::new_err(e.to_string()))?;
                overlaid = self
                    .inner
                    .operators
                    .overlay(&v)
                    .map_err(PyValueError::new_err)?;
                self.inner
                    .check_operators(&overlaid)
                    .map_err(PyValueError::new_err)?;
                &overlaid
            }
        };
        let text = text_of(text)?;
        let extra = spans_of(&self.inner, &text, extra_spans)?;
        let text_ref: &str = &text;
        let out = py.detach(|| {
            let found = self
                .inner
                .analyzer
                .analyze_with(text_ref.as_bytes(), &options, &extra);
            let mut guard = session
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            redacto_core::redact(text_ref, &found, ops, &mut guard)
        });
        let bytes: Vec<usize> = out.items.iter().flat_map(|i| [i.start, i.end]).collect();
        let chars = redacto_core::char_offsets(&out.text, &bytes);
        let items = out
            .items
            .iter()
            .zip(chars.chunks(2))
            .map(|(i, c)| {
                (
                    c[0],
                    c[1],
                    i.entity.to_string(),
                    i.text.clone(),
                    i.operator.to_string(),
                )
            })
            .collect();
        Ok((out.text, items))
    }
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", redacto_core::VERSION)?;
    m.add("KEY_CONTEXT", redacto_core::KEY_CONTEXT)?;
    m.add_class::<PySession>()?;
    m.add_class::<PyEngine>()?;
    m.add_function(wrap_pyfunction!(char_offset, m)?)?;
    m.add_function(wrap_pyfunction!(entities, m)?)?;
    m.add_function(wrap_pyfunction!(resolve, m)?)?;
    Ok(())
}
