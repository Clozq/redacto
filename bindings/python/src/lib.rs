//! Thin Python binding: converts types and calls `redacto_core`. No detection logic here.
//!
//! Boundary rules: valid input never raises (unknown entity names and bad operators are invalid:
//! ValueError). Strings with lone surrogates are read with each surrogate as one U+FFFD (one
//! character, three UTF-8 bytes, the same width `surrogatepass` gives it), so character offsets
//! line up with the caller's string. Offsets returned to Python are character offsets. Long calls
//! release the GIL. Keys never appear in reprs or messages.

use std::borrow::Cow;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt, PyString};
use redacto_core::{
    AnalyzeOptions, Engine, Finding, Key, Operators, RestoreState, Session, StreamContext,
    StreamOptions, StreamState, TokenStyle,
};

create_exception!(
    _core,
    VaultError,
    PyValueError,
    "A vault blob could not be made or read (wrong key, damaged data, a conflicting token)."
);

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
        let mut session = self.lock();
        session.expire_at(Instant::now());
        session.len()
    }

    /// Test hook: make the vault's first entry `seconds` older (no sleeping in tests).
    fn backdate(&self, seconds: f64) -> PyResult<()> {
        let by = Duration::try_from_secs_f64(seconds)
            .map_err(|_| PyValueError::new_err("seconds must be a small non-negative number"))?;
        self.lock().backdate(by);
        Ok(())
    }

    fn __repr__(&self) -> String {
        format!("Session({} surrogates)", self.__len__())
    }

    /// `text` with every pseudonym token this session emitted turned back into its original.
    fn restore(&self, py: Python<'_>, text: &Bound<'_, PyString>) -> PyResult<String> {
        let text = text_of(text)?;
        Ok(py.detach(|| self.lock().restore(&text)))
    }

    /// Wipe every surrogate and original.
    fn forget(&self, py: Python<'_>) {
        py.detach(|| self.lock().forget());
    }

    /// Wipe the vault this many seconds after its first entry (None: never).
    #[pyo3(signature = (seconds=None))]
    fn set_ttl(&self, seconds: Option<f64>) -> PyResult<()> {
        let ttl = match seconds {
            None => None,
            Some(s) if s > 0.0 => Some(
                Duration::try_from_secs_f64(s)
                    .map_err(|_| PyValueError::new_err("ttl is too large"))?,
            ),
            Some(_) => {
                return Err(PyValueError::new_err(
                    "ttl must be a positive number of seconds",
                ))
            }
        };
        self.lock().set_ttl(ttl);
        Ok(())
    }

    /// The vault, encrypted under `key`.
    fn export_vault<'py>(&self, py: Python<'py>, key: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let blob = py
            .detach(|| self.lock().export_vault(key))
            .map_err(|e| VaultError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &blob))
    }

    /// Add a blob's entries; returns how many were new. On any error nothing is added.
    fn import_vault(&self, py: Python<'_>, blob: &[u8], key: &[u8]) -> PyResult<usize> {
        py.detach(|| self.lock().import_vault(blob, key))
            .map_err(|e| VaultError::new_err(e.to_string()))
    }

    /// A restore stream over this session.
    fn restore_stream(slf: Py<Self>) -> PyRestoreStream {
        PyRestoreStream {
            session: slf,
            state: RestoreState::new(),
            finished: false,
        }
    }
}

impl PySession {
    fn lock(&self) -> MutexGuard<'_, Session> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Restores a stream: `feed` UTF-8 bytes, get back what is final; `finish` flushes. Output equals
/// restoring the whole input at once. Feeding releases the GIL.
#[pyclass(name = "RestoreStream", module = "redacto._core")]
struct PyRestoreStream {
    session: Py<PySession>,
    state: RestoreState,
    finished: bool,
}

impl PyRestoreStream {
    fn run(&mut self, py: Python<'_>, data: Option<&[u8]>) -> PyResult<Vec<u8>> {
        if self.finished {
            return Err(PyValueError::new_err("this stream is finished"));
        }
        let session = self.session.get();
        let state = &mut self.state;
        let out = py.detach(|| {
            let mut guard = session.lock();
            match data {
                Some(chunk) => state.feed(&mut guard, chunk),
                None => state.finish(&mut guard),
            }
        });
        if data.is_none() {
            self.finished = true;
        }
        Ok(out)
    }
}

#[pymethods]
impl PyRestoreStream {
    fn feed<'py>(&mut self, py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let out = self.run(py, Some(data))?;
        Ok(PyBytes::new(py, &out))
    }

    fn finish<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let out = self.run(py, None)?;
        Ok(PyBytes::new(py, &out))
    }

    #[getter]
    fn peak(&self) -> usize {
        self.state.peak()
    }

    fn __repr__(&self) -> String {
        format!("RestoreStream(peak={} bytes)", self.state.peak())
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

    /// A stream redacting with `session`: same operators, entities and threshold as `redact`.
    /// `max_match` (bytes kept whole across chunks) defaults to the longest match any detector
    /// can report; `line_mode` cuts only after newlines and holds no tail.
    #[pyo3(signature = (session, operators_json=None, entities=None, score_threshold=0.0, line_mode=false, max_match=None, batch=None))]
    #[allow(clippy::too_many_arguments)]
    fn stream(
        slf: &Bound<'_, Self>,
        session: Py<PySession>,
        operators_json: Option<&str>,
        entities: Option<Vec<String>>,
        score_threshold: f64,
        line_mode: bool,
        max_match: Option<usize>,
        batch: Option<usize>,
    ) -> PyResult<PyStream> {
        let me = slf.get();
        let options = options(&me.inner, entities, score_threshold)?;
        let operators = match operators_json {
            None => me.inner.operators.clone(),
            Some(j) => overlay(&me.inner, j)?,
        };
        let mut opts = StreamOptions::for_analyzer(&me.inner.analyzer);
        if let Some(m) = max_match {
            if m == 0 {
                return Err(PyValueError::new_err("max_match must be at least 1 byte"));
            }
            opts.max_match = m;
        }
        if let Some(b) = batch {
            opts.batch = b.max(1);
        }
        opts.line_mode = line_mode;
        Ok(PyStream {
            engine: slf.clone().unbind(),
            session,
            operators,
            options,
            state: StreamState::new(opts),
            finished: false,
        })
    }

    /// The longest match a stream keeps whole by default (bytes).
    fn max_match(&self) -> usize {
        self.inner.analyzer.max_match()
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
                overlaid = overlay(&self.inner, j)?;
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
        Ok(python_result(out))
    }

    /// `redact` over many texts with one session, in input order: detection runs in parallel on
    /// at most `threads` threads (0: one per CPU, capped at 8) with the GIL released.
    #[pyo3(signature = (texts, session, operators_json=None, entities=None, score_threshold=0.0, extra_spans=None, threads=0))]
    #[allow(clippy::too_many_arguments)]
    fn redact_batch<'py>(
        &self,
        py: Python<'py>,
        texts: Vec<Bound<'py, PyString>>,
        session: &PySession,
        operators_json: Option<&str>,
        entities: Option<Vec<String>>,
        score_threshold: f64,
        extra_spans: Option<Vec<Option<Vec<PySpan>>>>,
        threads: usize,
    ) -> PyResult<Vec<Bound<'py, PyAny>>> {
        let options = options(&self.inner, entities, score_threshold)?;
        let overlaid;
        let ops = match operators_json {
            None => &self.inner.operators,
            Some(j) => {
                overlaid = overlay(&self.inner, j)?;
                &overlaid
            }
        };
        let owned: Vec<Cow<'_, str>> = texts.iter().map(text_of).collect::<PyResult<_>>()?;
        let mut extras = Vec::new();
        if let Some(spans) = extra_spans {
            if spans.len() != owned.len() {
                return Err(PyValueError::new_err(
                    "extra_spans must have one entry (or None) per text",
                ));
            }
            for (text, s) in owned.iter().zip(spans) {
                extras.push(spans_of(&self.inner, text, s)?);
            }
        }
        let refs: Vec<&str> = owned.iter().map(|t| t.as_ref()).collect();
        let outs = py.detach(|| {
            let found = self
                .inner
                .analyzer
                .analyze_batch(&refs, &options, &extras, threads);
            let redacted =
                redacto_core::redact_batch(&refs, &found, ops, &mut session.lock(), threads);
            redacted
                .into_iter()
                .map(|out| {
                    let chars = char_positions(&out);
                    (out, chars)
                })
                .collect::<Vec<_>>()
        });
        // The results are acyclic, so pause the cycle collector while making them: otherwise
        // it sweeps every live object many times over a large batch.
        let gc = py.import("gc")?;
        let was_on = gc.call_method0("isenabled")?.is_truthy()?;
        if was_on {
            gc.call_method0("disable")?;
        }
        let built = Builders::new(py).and_then(|mut build| {
            outs.into_iter()
                .map(|(out, chars)| build.result(out, &chars))
                .collect::<PyResult<Vec<_>>>()
        });
        if was_on {
            gc.call_method0("enable")?;
        }
        built
    }
}

/// Builds `redacto.types.RedactResult` / `OperatorResult` instances without running their
/// Python `__init__`: `object.__new__` and each slot's own descriptor, so a batch pays no Python
/// frame per item. The classes are frozen slots dataclasses with no `__post_init__` (a test
/// keeps it so), so the instances equal constructed ones.
struct Builders<'py> {
    new: Bound<'py, PyAny>,
    result_cls: Bound<'py, PyAny>,
    item_cls: Bound<'py, PyAny>,
    result_set: Vec<Bound<'py, PyAny>>,
    item_set: Vec<Bound<'py, PyAny>>,
    names: std::collections::HashMap<String, Bound<'py, PyString>>,
}

impl<'py> Builders<'py> {
    fn new(py: Python<'py>) -> PyResult<Self> {
        let types = py.import("redacto.types")?;
        let result_cls = types.getattr("RedactResult")?;
        let item_cls = types.getattr("OperatorResult")?;
        let setters =
            |cls: &Bound<'py, PyAny>, fields: &[&str]| -> PyResult<Vec<Bound<'py, PyAny>>> {
                let own = cls.getattr("__dict__")?;
                fields
                    .iter()
                    .map(|f| own.get_item(*f)?.getattr("__set__"))
                    .collect()
            };
        Ok(Builders {
            new: py
                .import("builtins")?
                .getattr("object")?
                .getattr("__new__")?,
            result_set: setters(&result_cls, &["text", "items"])?,
            item_set: setters(
                &item_cls,
                &["start", "end", "entity_type", "text", "operator"],
            )?,
            result_cls,
            item_cls,
            names: std::collections::HashMap::new(),
        })
    }

    fn name(&mut self, s: &str) -> Bound<'py, PyString> {
        let py = self.new.py();
        self.names
            .entry(s.to_string())
            .or_insert_with(|| PyString::new(py, s))
            .clone()
    }

    fn result(
        &mut self,
        out: redacto_core::Redacted,
        chars: &[usize],
    ) -> PyResult<Bound<'py, PyAny>> {
        let py = self.new.py();
        let mut items = Vec::with_capacity(out.items.len());
        for (i, c) in out.items.iter().zip(chars.chunks(2)) {
            let obj = self.new.call1((&self.item_cls,))?;
            let entity = self.name(&i.entity);
            let operator = self.name(i.operator);
            self.item_set[0].call1((&obj, c[0]))?;
            self.item_set[1].call1((&obj, c[1]))?;
            self.item_set[2].call1((&obj, entity))?;
            self.item_set[3].call1((&obj, &i.text))?;
            self.item_set[4].call1((&obj, operator))?;
            items.push(obj);
        }
        let obj = self.new.call1((&self.result_cls,))?;
        self.result_set[0].call1((&obj, out.text))?;
        self.result_set[1].call1((&obj, pyo3::types::PyList::new(py, items)?))?;
        Ok(obj)
    }
}

/// Character offsets of every item's start and end in the new text.
fn char_positions(out: &redacto_core::Redacted) -> Vec<usize> {
    let bytes: Vec<usize> = out.items.iter().flat_map(|i| [i.start, i.end]).collect();
    redacto_core::char_offsets(&out.text, &bytes)
}

/// A core result as `(new_text, items)` with character offsets.
fn python_result(out: redacto_core::Redacted) -> (String, Vec<PyItem>) {
    let chars = char_positions(&out);
    python_items(out, &chars)
}

fn python_items(out: redacto_core::Redacted, chars: &[usize]) -> (String, Vec<PyItem>) {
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
    (out.text, items)
}

/// The engine's operators with `operators_json` laid over them, checked against its entities.
fn overlay(engine: &Engine, operators_json: &str) -> PyResult<Operators> {
    let v: serde_json::Value =
        serde_json::from_str(operators_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let ops = engine
        .operators
        .overlay(&v)
        .map_err(PyValueError::new_err)?;
    engine
        .check_operators(&ops)
        .map_err(PyValueError::new_err)?;
    Ok(ops)
}

/// A redaction stream over one engine and session: `feed` bytes, get back what is final;
/// `finish` flushes. Output equals one-shot redaction of the whole input (see the core's
/// stream module); invalid UTF-8 becomes U+FFFD. Feeding releases the GIL.
#[pyclass(name = "Stream", module = "redacto._core")]
struct PyStream {
    engine: Py<PyEngine>,
    session: Py<PySession>,
    operators: Operators,
    options: AnalyzeOptions,
    state: StreamState,
    finished: bool,
}

impl PyStream {
    fn run(&mut self, py: Python<'_>, data: Option<&[u8]>) -> PyResult<Vec<u8>> {
        if self.finished {
            return Err(PyValueError::new_err("this stream is finished"));
        }
        let engine = self.engine.get();
        let session = self.session.get();
        let (state, operators, options) = (&mut self.state, &self.operators, &self.options);
        let out = py.detach(|| {
            let cx = StreamContext {
                analyzer: &engine.inner.analyzer,
                options,
                operators,
            };
            let mut guard = session
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match data {
                Some(chunk) => state.feed(&cx, &mut guard, chunk),
                None => state.finish(&cx, &mut guard),
            }
        });
        if data.is_none() {
            self.finished = true;
        }
        Ok(out)
    }
}

#[pymethods]
impl PyStream {
    /// Take a chunk of UTF-8 bytes; returns the redacted text that is final so far.
    fn feed<'py>(&mut self, py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let out = self.run(py, Some(data))?;
        Ok(PyBytes::new(py, &out))
    }

    /// End of input: the rest, redacted. The stream cannot be fed afterwards.
    fn finish<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let out = self.run(py, None)?;
        Ok(PyBytes::new(py, &out))
    }

    /// Most bytes held at once.
    #[getter]
    fn peak(&self) -> usize {
        self.state.peak()
    }

    fn __repr__(&self) -> String {
        format!("Stream(peak={} bytes)", self.state.peak())
    }
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", redacto_core::VERSION)?;
    m.add("KEY_CONTEXT", redacto_core::KEY_CONTEXT)?;
    m.add_class::<PySession>()?;
    m.add_class::<PyEngine>()?;
    m.add_class::<PyStream>()?;
    m.add_class::<PyRestoreStream>()?;
    m.add("VaultError", m.py().get_type::<VaultError>())?;
    m.add("VAULT_MIN_KEY", redacto_core::VAULT_MIN_KEY)?;
    m.add("DEFAULT_BATCH", redacto_core::DEFAULT_BATCH)?;
    m.add_function(wrap_pyfunction!(char_offset, m)?)?;
    m.add_function(wrap_pyfunction!(entities, m)?)?;
    m.add_function(wrap_pyfunction!(resolve, m)?)?;
    Ok(())
}
