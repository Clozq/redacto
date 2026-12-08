//! Thin Python binding: converts types and calls `redacto_core`. No detection logic here.
//!
//! Boundary rules: valid input never raises (unknown entity names and bad operators are invalid:
//! ValueError). Strings with lone surrogates are read with each surrogate as one U+FFFD (one
//! character, three UTF-8 bytes, the same width `surrogatepass` gives it), so character offsets
//! line up with the caller's string. Offsets returned to Python are character offsets. Long calls
//! release the GIL. Keys never appear in reprs or messages.

use std::borrow::Cow;
use std::sync::{Mutex, OnceLock};

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyInt, PyString};
use redacto_core::{AnalyzeOptions, Analyzer, Finding, Key, Operators, Session, TokenStyle};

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

fn builtin() -> &'static Analyzer {
    static ANALYZER: OnceLock<Analyzer> = OnceLock::new();
    ANALYZER.get_or_init(Analyzer::builtin)
}

fn options(entities: Option<Vec<String>>, score_threshold: f64) -> PyResult<AnalyzeOptions> {
    if let Some(wanted) = &entities {
        let unknown = builtin().unknown_entities(wanted);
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

fn to_python_findings(text: &str, found: &[Finding]) -> Vec<(String, usize, usize, f64)> {
    let bytes: Vec<usize> = found.iter().flat_map(|f| [f.start, f.end]).collect();
    let chars = redacto_core::char_offsets(text, &bytes);
    found
        .iter()
        .zip(chars.chunks(2))
        .map(|(f, c)| (f.entity.to_string(), c[0], c[1], f.score))
        .collect()
}

/// `(entity_type, start, end, score)` per finding, character offsets, sorted by start.
#[pyfunction]
#[pyo3(signature = (text, entities=None, score_threshold=0.0))]
fn analyze(
    py: Python<'_>,
    text: &Bound<'_, PyString>,
    entities: Option<Vec<String>>,
    score_threshold: f64,
) -> PyResult<Vec<(String, usize, usize, f64)>> {
    let options = options(entities, score_threshold)?;
    let text = text_of(text)?;
    let text_ref: &str = &text;
    let found = py.detach(|| builtin().analyze(text_ref.as_bytes(), &options));
    Ok(to_python_findings(&text, &found))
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

/// One applied operator: `(start, end, entity_type, new_text, operator)`.
type PyItem = (usize, usize, String, String, String);

/// Redact `text`: `(new_text, [(start, end, entity_type, new_text, operator)])`, character
/// offsets into the new text. `operators_json` is `{"DEFAULT"|entity: {"type": ...}}` as JSON.
#[pyfunction]
#[pyo3(signature = (text, session, operators_json=None, entities=None, score_threshold=0.0))]
fn redact(
    py: Python<'_>,
    text: &Bound<'_, PyString>,
    session: &PySession,
    operators_json: Option<&str>,
    entities: Option<Vec<String>>,
    score_threshold: f64,
) -> PyResult<(String, Vec<PyItem>)> {
    let options = options(entities, score_threshold)?;
    let ops = match operators_json {
        None => Operators::default(),
        Some(j) => {
            let v: serde_json::Value =
                serde_json::from_str(j).map_err(|e| PyValueError::new_err(e.to_string()))?;
            let ops = Operators::from_json(&v).map_err(PyValueError::new_err)?;
            // A misspelt key would silently leave that entity on DEFAULT (often `keep`): refuse it.
            let unknown = builtin().unknown_entities(&ops.entities());
            if !unknown.is_empty() {
                return Err(PyValueError::new_err(format!(
                    "unknown entity types in operators: {unknown:?}"
                )));
            }
            ops
        }
    };
    let text = text_of(text)?;
    let text_ref: &str = &text;
    let out = py.detach(|| {
        let found = builtin().analyze(text_ref.as_bytes(), &options);
        let mut guard = session
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        redacto_core::redact(text_ref, &found, &ops, &mut guard)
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

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", redacto_core::VERSION)?;
    m.add("KEY_CONTEXT", redacto_core::KEY_CONTEXT)?;
    m.add_class::<PySession>()?;
    m.add_function(wrap_pyfunction!(char_offset, m)?)?;
    m.add_function(wrap_pyfunction!(entities, m)?)?;
    m.add_function(wrap_pyfunction!(analyze, m)?)?;
    m.add_function(wrap_pyfunction!(redact, m)?)?;
    Ok(())
}
