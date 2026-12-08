//! redacto core: every piece of detection, redaction and pseudonym logic lives here.
//! Bindings only convert types and call into this crate.

#![forbid(unsafe_code)]

/// The crate version; the Python package reports the same string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Character index of `byte_index` in `text`.
///
/// Detectors work on bytes; Python callers expect character offsets. A byte index inside a
/// multi-byte character counts as that character's start, and an index past the end clamps to
/// the text's character length. Never panics.
pub fn char_offset(text: &str, byte_index: usize) -> usize {
    let mut end = byte_index.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].chars().count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_is_identity() {
        assert_eq!(char_offset("hello", 3), 3);
    }

    #[test]
    fn multibyte_counts_characters() {
        // "é" is two bytes, so byte 3 is the start of the first "l".
        assert_eq!(char_offset("héllo", 3), 2);
    }

    #[test]
    fn mid_character_clamps_back() {
        assert_eq!(char_offset("héllo", 2), 1);
    }

    #[test]
    fn past_end_clamps_to_length() {
        assert_eq!(char_offset("日本", 99), 2);
        assert_eq!(char_offset("", 5), 0);
    }
}
