//! Thin Python binding: converts types and calls `redacto_core`. No detection logic here.
//!
//! Boundary rules: valid input never raises (unknown entity names are invalid: ValueError). Strings with lone surrogates are read with each
//! surrogate as one U+FFFD (one character, three UTF-8 bytes, the same width `surrogatepass`
//! gives it), so character offsets line up with the caller's string. Offsets returned to Python
//! are character offsets. Long calls release the GIL.

use std::borrow::Cow;
use std::sync::OnceLock;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyInt, PyString};
use redacto_core::{AnalyzeOptions, Analyzer};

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

/// `(entity_type, start, end, score)` per finding, character offsets, sorted by start.
#[pyfunction]
#[pyo3(signature = (text, entities=None, score_threshold=0.0))]
fn analyze(
    py: Python<'_>,
    text: &Bound<'_, PyString>,
    entities: Option<Vec<String>>,
    score_threshold: f64,
) -> PyResult<Vec<(String, usize, usize, f64)>> {
    if let Some(wanted) = &entities {
        let unknown = builtin().unknown_entities(wanted);
        if !unknown.is_empty() {
            return Err(PyValueError::new_err(format!(
                "unknown entity types: {unknown:?}"
            )));
        }
    }
    let text = text_of(text)?;
    let options = AnalyzeOptions {
        entities,
        score_threshold,
    };
    let text_ref: &str = &text;
    let found = py.detach(|| builtin().analyze(text_ref.as_bytes(), &options));
    let bytes: Vec<usize> = found.iter().flat_map(|f| [f.start, f.end]).collect();
    let chars = redacto_core::char_offsets(&text, &bytes);
    Ok(found
        .iter()
        .zip(chars.chunks(2))
        .map(|(f, c)| (f.entity.to_string(), c[0], c[1], f.score))
        .collect())
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", redacto_core::VERSION)?;
    m.add_function(wrap_pyfunction!(char_offset, m)?)?;
    m.add_function(wrap_pyfunction!(entities, m)?)?;
    m.add_function(wrap_pyfunction!(analyze, m)?)?;
    Ok(())
}
