//! redacto core: every piece of detection, redaction and pseudonym logic lives here.
//! Bindings only convert types and call into this crate.

#![forbid(unsafe_code)]

mod config;
mod detect;
mod dictionary;
mod offsets;
mod operators;
mod pseudonym;
mod resolve;
mod session;
mod stream;
mod synthetic;
mod validate;

pub use config::{Engine, DEFAULT_EXTERNAL_ENTITIES};
pub use detect::{AnalyzeOptions, Analyzer, Finding, BUILTIN_MAX_MATCH, ENTITIES};
pub use offsets::{byte_offsets, char_offset, char_offsets};
pub use operators::{redact, Item, Operator, Operators, Redacted};
pub use pseudonym::{normalize, Key, TokenStyle, KEY_CONTEXT};
pub use resolve::resolve_overlaps;
pub use session::Session;
pub use stream::{StreamContext, StreamOptions, StreamState, DEFAULT_BATCH};

/// The crate version; the Python package reports the same string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
