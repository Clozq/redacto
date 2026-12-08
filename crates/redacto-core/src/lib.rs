//! redacto core: every piece of detection, redaction and pseudonym logic lives here.
//! Bindings only convert types and call into this crate.

#![forbid(unsafe_code)]

mod detect;
mod offsets;
mod resolve;
mod validate;

pub use detect::{AnalyzeOptions, Analyzer, Finding, ENTITIES};
pub use offsets::{byte_offsets, char_offset, char_offsets};

/// The crate version; the Python package reports the same string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
