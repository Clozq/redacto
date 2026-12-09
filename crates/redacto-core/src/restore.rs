//! Restoring a stream: text in chunks of any size, the same output as restoring it whole.
//!
//! A token starting before `len - (longest - 1)` lies wholly inside the buffer, so every match
//! the finder reports there is the one a whole-text pass reports too (no assertions, literals
//! only). The rest waits for the next chunk; a token crossing the cut is emitted whole.

use crate::session::Session;

/// What a restore stream has seen but not yet emitted.
#[derive(Default)]
pub struct RestoreState {
    buf: Vec<u8>,
    peak: usize,
}

impl RestoreState {
    pub fn new() -> RestoreState {
        RestoreState::default()
    }

    /// Most bytes held at once.
    pub fn peak(&self) -> usize {
        self.peak
    }

    /// Take a chunk; returns whatever text is final. Chunks of whole UTF-8 characters give
    /// output of whole characters.
    pub fn feed(&mut self, session: &mut Session, chunk: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(chunk);
        self.peak = self.peak.max(self.buf.len());
        let hold = session
            .restorer()
            .map_or(0, |r| r.longest.saturating_sub(1));
        let Some(cut) = self.buf.len().checked_sub(hold) else {
            return Vec::new();
        };
        let cut = floor_char(&self.buf, cut);
        if cut == 0 {
            return Vec::new();
        }
        let (out, end) = session.restore_bytes(&self.buf, cut);
        self.buf.drain(..end);
        out
    }

    /// End of input: everything left, restored.
    pub fn finish(&mut self, session: &mut Session) -> Vec<u8> {
        let buf = std::mem::take(&mut self.buf);
        session.restore_bytes(&buf, buf.len()).0
    }
}

/// Step back to the start of a UTF-8 character (at most 3 bytes, so invalid input still moves).
fn floor_char(buf: &[u8], mut i: usize) -> usize {
    let stop = i.saturating_sub(3);
    while i > stop && i < buf.len() && buf[i] & 0xC0 == 0x80 {
        i -= 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Key, TokenStyle};

    #[test]
    fn split_tokens_restore_and_unknown_ones_stay() {
        let mut s = Session::new(Key::derive(b"FAKE-k"), TokenStyle::default()).expect("style");
        let t = s.pseudonym("EMAIL_ADDRESS", "jane@example.com");
        let text = format!("hi {t}, not <EMAIL_ADDRESS_00000000> é {t}");
        let want = s.restore(&text);
        assert_eq!(
            want,
            "hi jane@example.com, not <EMAIL_ADDRESS_00000000> é jane@example.com"
        );
        for size in 1..=text.len() {
            let mut st = RestoreState::new();
            let mut out = Vec::new();
            for piece in text.as_bytes().chunks(size) {
                out.extend(st.feed(&mut s, piece));
            }
            out.extend(st.finish(&mut s));
            assert_eq!(String::from_utf8(out).expect("utf-8"), want, "size {size}");
            assert!(st.peak() < t.len() + size + 4);
        }
    }
}
