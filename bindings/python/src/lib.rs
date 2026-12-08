//! Thin Python binding: converts types and calls `redacto_core`. No detection logic here.
//!
//! Boundary rule: valid input never raises. Strings with lone surrogates are read with each
//! surrogate as one U+FFFD (one character, three UTF-8 bytes, the same width `surrogatepass`
//! gives it), so character offsets line up with the caller's string.

use std::borrow::Cow;

use pyo3::prelude::*;
use pyo3::types::{PyInt, PyString};

/// The text of a Python string, with lone surrogates replaced one-for-one by U+FFFD.
fn text_of<'a>(s: &'a Bound<'_, PyString>) -> PyResult<Cow<'a, str>> {
    match s.to_str() {
        Ok(text) => Ok(Cow::Borrowed(text)),
        Err(_) => {
            let units = s.call_method1("encode", ("utf-16-le", "surrogatepass"))?;
            let bytes: &[u8] = units.extract()?;
            let utf16: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect();
            Ok(Cow::Owned(String::from_utf16_lossy(&utf16)))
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

/// Character index of a UTF-8 byte offset in `text` (clamped; never raises).
#[pyfunction]
fn char_offset(text: &Bound<'_, PyString>, byte_index: &Bound<'_, PyInt>) -> PyResult<usize> {
    Ok(redacto_core::char_offset(
        &text_of(text)?,
        index_of(byte_index)?,
    ))
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", redacto_core::VERSION)?;
    m.add_function(wrap_pyfunction!(char_offset, m)?)?;
    Ok(())
}
