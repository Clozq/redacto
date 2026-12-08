//! Byte ↔ character offset conversion. Detectors work on bytes; Python callers use characters.

/// Character index of `byte_index` in `text`.
///
/// A byte index inside a multi-byte character counts as that character's start, and an index
/// past the end clamps to the text's character length. Never panics.
pub fn char_offset(text: &str, byte_index: usize) -> usize {
    let mut end = byte_index.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].chars().count()
}

/// Character indexes of many byte offsets, in one pass over `text` (any order, same rules as
/// [`char_offset`]).
pub fn char_offsets(text: &str, byte_offsets: &[usize]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..byte_offsets.len()).collect();
    order.sort_unstable_by_key(|&i| byte_offsets[i]);
    let mut out = vec![0; byte_offsets.len()];
    // A character counts once it ends at or before the target byte.
    let mut ends = text
        .char_indices()
        .map(|(b, c)| b + c.len_utf8())
        .peekable();
    let mut chars = 0;
    for i in order {
        while ends.next_if(|&end| end <= byte_offsets[i]).is_some() {
            chars += 1;
        }
        out[i] = chars;
    }
    out
}

/// Byte offsets of many character indexes in `text` (any order); indexes past the end clamp to
/// `text.len()`.
pub fn byte_offsets(text: &str, char_indexes: &[usize]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..char_indexes.len()).collect();
    order.sort_unstable_by_key(|&i| char_indexes[i]);
    let mut out = vec![text.len(); char_indexes.len()];
    let mut iter = text.char_indices().enumerate().peekable();
    for i in order {
        let target = char_indexes[i];
        while let Some(&(c, _)) = iter.peek() {
            if c < target {
                iter.next();
            } else {
                break;
            }
        }
        out[i] = iter.peek().map_or(text.len(), |&(_, (b, _))| b);
    }
    out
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
        assert_eq!(char_offset("héllo", 3), 2);
        assert_eq!(char_offset("héllo", 2), 1);
        assert_eq!(char_offset("日本", 99), 2);
        assert_eq!(char_offset("", 5), 0);
    }

    #[test]
    fn batch_matches_single() {
        let text = "a😀bé日本 x";
        let offsets: Vec<usize> = (0..=text.len() + 2).rev().collect();
        let single: Vec<usize> = offsets.iter().map(|&b| char_offset(text, b)).collect();
        assert_eq!(char_offsets(text, &offsets), single);
    }

    #[test]
    fn byte_offsets_round_trip() {
        let text = "a😀bé日本 x";
        let n = text.chars().count();
        let chars: Vec<usize> = (0..=n + 1).collect();
        let bytes = byte_offsets(text, &chars);
        for (c, b) in chars.iter().zip(&bytes) {
            assert_eq!(char_offset(text, *b), (*c).min(n));
        }
    }
}
