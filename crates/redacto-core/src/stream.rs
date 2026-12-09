//! Streaming redaction: text in chunks of any size, the same output a one-shot `redact` gives,
//! holding a bounded tail.
//!
//! Each pass scans the buffer and emits up to a cut point that no candidate crosses, at least
//! `max_match` (+ a margin for edge checks) before the buffer's end, so every candidate that
//! starts before the cut is complete and was judged with its right-hand context. Candidates on
//! either side of the cut never overlap, so resolving the left ones alone gives the one-shot
//! result for them. The next pass keeps a little text before the cut as context (word and number
//! edges, regex assertions) and starts every search at the cut, where a whole-input search would
//! resume too, since no match crosses it. Surrogates come from the same session in the same
//! order, so pseudonyms and synthetic values match as well.
//!
//! A match longer than `max_match` makes the stream wait for its end; only when matches chain
//! past a cap (16 x the tail, at least 1 MiB) may one be cut. Line mode cuts only after a newline
//! and holds no tail (values split across batches on a line break, such as a private key block,
//! can be missed).

use crate::detect::{AnalyzeOptions, Analyzer};
use crate::operators::{redact, Operators};
use crate::resolve::resolve;
use crate::session::Session;

/// Bytes past a match's end its edge checks may read.
const MARGIN: usize = 64;
/// Bytes kept before a cut for the next pass's look-behind checks (word and number edges, and
/// the URL-userinfo walk-back that tells a password from an email).
const CONTEXT: usize = 1024;
const _: () = assert!(CONTEXT >= crate::validate::URL_LOOKBACK + MARGIN);
/// Pending bytes past which a stream stops waiting for a clean cut (chains of overlapping
/// matches): it then emits through the matches if it can, else cuts one (documented).
const MIN_CAP: usize = 1 << 20;
/// Bytes gathered beyond the tail before a pass (keeps rescans of the tail cheap).
pub const DEFAULT_BATCH: usize = 64 * 1024;

/// How a stream cuts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamOptions {
    /// Longest match kept whole (see `Analyzer::max_match`).
    pub max_match: usize,
    /// Cut only after a newline, holding no tail.
    pub line_mode: bool,
    /// Bytes gathered beyond the tail before a pass.
    pub batch: usize,
}

impl StreamOptions {
    /// Normal mode, holding back the analyzer's longest match.
    pub fn for_analyzer(analyzer: &Analyzer) -> StreamOptions {
        StreamOptions {
            max_match: analyzer.max_match(),
            line_mode: false,
            batch: DEFAULT_BATCH,
        }
    }
}

/// What one stream has seen but not yet emitted.
pub struct StreamState {
    opts: StreamOptions,
    /// Whole UTF-8 characters only; bytes before `from` are context, already emitted.
    buf: Vec<u8>,
    from: usize,
    /// An incomplete character at the end of the last chunk.
    partial: Vec<u8>,
    peak: usize,
    /// After a pass found no cut, the pending size at which to try again (keeps waiting linear).
    retry: usize,
}

/// The engine pieces a pass needs.
pub struct StreamContext<'a> {
    pub analyzer: &'a Analyzer,
    pub options: &'a AnalyzeOptions,
    pub operators: &'a Operators,
}

impl StreamState {
    pub fn new(opts: StreamOptions) -> StreamState {
        StreamState {
            opts,
            buf: Vec::new(),
            from: 0,
            partial: Vec::new(),
            peak: 0,
            retry: 0,
        }
    }

    /// Most bytes held at once.
    pub fn peak(&self) -> usize {
        self.peak
    }

    /// Take a chunk; returns whatever text is final.
    pub fn feed(&mut self, cx: &StreamContext<'_>, session: &mut Session, chunk: &[u8]) -> Vec<u8> {
        self.push_utf8(chunk);
        self.peak = self.peak.max(self.buf.len() + self.partial.len());
        let pending = self.buf.len() - self.from;
        let hold = self.opts.max_match + MARGIN;
        let due = if self.opts.line_mode {
            pending >= self.opts.batch && (pending >= self.retry || chunk.contains(&b'\n'))
        } else {
            pending >= (hold + self.opts.batch).max(self.retry)
        };
        if !due {
            return Vec::new();
        }
        let out = self.pass(cx, session, false);
        if out.is_empty() && self.buf.len() - self.from == pending {
            self.retry = pending + (pending / 4).max(self.opts.batch);
        } else {
            self.retry = 0;
        }
        out
    }

    /// End of input: everything left, redacted.
    pub fn finish(&mut self, cx: &StreamContext<'_>, session: &mut Session) -> Vec<u8> {
        if !self.partial.is_empty() {
            self.partial.clear();
            self.buf.extend_from_slice("\u{FFFD}".as_bytes());
        }
        let out = if self.buf.len() > self.from {
            self.pass(cx, session, true)
        } else {
            Vec::new()
        };
        self.buf.clear();
        self.from = 0;
        self.retry = 0;
        out
    }

    /// Append `chunk`, keeping the buffer valid UTF-8: invalid bytes become U+FFFD and a
    /// character split at the chunk's end waits for the next one.
    fn push_utf8(&mut self, chunk: &[u8]) {
        let mut data = std::mem::take(&mut self.partial);
        data.extend_from_slice(chunk);
        let mut rest = &data[..];
        loop {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    self.buf.extend_from_slice(s.as_bytes());
                    break;
                }
                Err(e) => {
                    let valid = e.valid_up_to();
                    self.buf.extend_from_slice(&rest[..valid]);
                    match e.error_len() {
                        Some(n) => {
                            self.buf.extend_from_slice("\u{FFFD}".as_bytes());
                            rest = &rest[valid + n..];
                        }
                        None => {
                            self.partial = rest[valid..].to_vec();
                            break;
                        }
                    }
                }
            }
        }
    }

    fn pass(&mut self, cx: &StreamContext<'_>, session: &mut Session, last: bool) -> Vec<u8> {
        let mut reach = Vec::new();
        let candidates =
            cx.analyzer
                .candidates(&self.buf, cx.options, &[], self.from, Some(&mut reach));
        let cut = if last {
            self.buf.len()
        } else {
            match self.choose_cut(&reach) {
                Some(cut) => cut,
                None => return Vec::new(),
            }
        };
        let left = candidates
            .into_iter()
            .filter(|(f, _)| f.end <= cut)
            .collect();
        let mut found = resolve(left, &self.buf);
        for f in &mut found {
            f.start -= self.from;
            f.end -= self.from;
        }
        let text = std::str::from_utf8(&self.buf[self.from..cut])
            .expect("the buffer holds whole characters and cuts fall between them");
        let out = redact(text, &found, cx.operators, session)
            .text
            .into_bytes();
        let keep = floor_char(&self.buf, cut.saturating_sub(CONTEXT));
        self.buf.drain(..keep);
        self.from = cut - keep;
        out
    }

    /// The emit point for this pass, or None to wait for more input.
    fn choose_cut(&self, spans: &[(usize, usize)]) -> Option<usize> {
        let len = self.buf.len();
        let hold = self.opts.max_match + MARGIN;
        if self.opts.line_mode {
            if let Some(cut) = self.newline_cut(spans) {
                return Some(cut);
            }
            if len - self.from < hold + self.opts.batch {
                return None; // a long line: wait until the normal cut has room
            }
        }
        let limit = floor_char(&self.buf, len.checked_sub(hold)?);
        if limit <= self.from {
            return None;
        }
        // Step left past every candidate the cut would split.
        let mut cut = limit;
        while let Some(start) = crossing(spans, cut).map(|(s, _)| s) {
            cut = start;
        }
        if cut > self.from {
            return Some(cut);
        }
        // Matches cover everything back to the last cut: a match longer than `max_match` ends
        // once the buffer grows past it, so wait, unless matches chain on past the cap.
        if len - self.from <= (16 * hold).max(MIN_CAP) {
            return None;
        }
        // Emit through the matches covering the limit, whole, if their end has been judged
        // with its right-hand context; otherwise cut at the limit.
        let mut cut = limit;
        while let Some(end) = crossing(spans, cut).map(|(_, e)| e) {
            cut = end;
        }
        Some(if cut + MARGIN <= len { cut } else { limit })
    }

    /// The last point just after a newline that no candidate crosses.
    fn newline_cut(&self, spans: &[(usize, usize)]) -> Option<usize> {
        let mut end = self.buf.len();
        loop {
            let at = self.buf[self.from..end].iter().rposition(|&b| b == b'\n')?;
            let cut = self.from + at + 1;
            match crossing(spans, cut) {
                None => return Some(cut),
                Some((start, _)) => end = start.max(self.from),
            }
        }
    }
}

/// The earliest-starting span that strictly contains `cut`, with its widest end.
fn crossing(spans: &[(usize, usize)], cut: usize) -> Option<(usize, usize)> {
    spans.iter().filter(|&&(s, e)| s < cut && cut < e).fold(
        None,
        |acc: Option<(usize, usize)>, &(s, e)| match acc {
            None => Some((s, e)),
            Some((a, b)) => Some((a.min(s), b.max(e))),
        },
    )
}

fn floor_char(buf: &[u8], mut i: usize) -> usize {
    i = i.min(buf.len());
    while i > 0 && i < buf.len() && buf[i] & 0xC0 == 0x80 {
        i -= 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Key, TokenStyle};

    fn run(text: &[u8], chunk: usize, opts: StreamOptions) -> (String, usize) {
        let analyzer = Analyzer::builtin();
        let options = AnalyzeOptions::default();
        let operators = Operators::default();
        let cx = StreamContext {
            analyzer: &analyzer,
            options: &options,
            operators: &operators,
        };
        let mut session = Session::new(Key::derive(b"k"), TokenStyle::default()).expect("style");
        let mut state = StreamState::new(opts);
        let mut out = Vec::new();
        for piece in text.chunks(chunk) {
            out.extend(state.feed(&cx, &mut session, piece));
        }
        out.extend(state.finish(&cx, &mut session));
        (String::from_utf8(out).expect("utf-8 out"), state.peak())
    }

    fn small(line_mode: bool) -> StreamOptions {
        StreamOptions {
            max_match: 64,
            line_mode,
            batch: 1,
        }
    }

    #[test]
    fn split_characters_wait_and_invalid_bytes_become_replacement() {
        let text = "é jane@example.com ü".as_bytes();
        let (out, _) = run(text, 1, small(false));
        assert_eq!(out, "é <EMAIL_ADDRESS> ü");
        let (out, _) = run(b"a\xffb jane@example.com \xc3", 2, small(false));
        assert_eq!(out, "a\u{FFFD}b <EMAIL_ADDRESS> \u{FFFD}");
    }

    #[test]
    fn tail_is_bounded_and_values_across_chunks_are_found() {
        let line = "mail jane@example.com, card 4111 1111 1111 1111 ok\n";
        let text = line.repeat(2000);
        let (out, peak) = run(text.as_bytes(), 7, small(false));
        assert_eq!(
            out,
            "mail <EMAIL_ADDRESS>, card <CREDIT_CARD> ok\n".repeat(2000)
        );
        assert!(peak < 64 + MARGIN + CONTEXT + 64, "peak {peak}");
        let (lined, _) = run(text.as_bytes(), 7, small(true));
        assert_eq!(lined, out);
    }

    #[test]
    fn crossing_picks_the_widest_cover() {
        assert_eq!(crossing(&[(0, 5), (3, 9), (10, 12)], 4), Some((0, 9)));
        assert_eq!(crossing(&[(0, 5)], 5), None);
    }
}
