//! Validators: each takes the haystack and a candidate span and returns the accepted span
//! (sometimes trimmed), or `None` to reject it.

use std::net::{Ipv4Addr, Ipv6Addr};

pub(crate) type Span = (usize, usize);

/// What a candidate must pass before it becomes a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    None,
    Email,
    PhoneE164,
    PhoneNanp,
    Ssn,
    Card,
    Iban,
    Ipv4,
    Ipv6,
    KeyBody,
}

pub(crate) fn check(kind: Check, hay: &[u8], span: Span) -> Option<Span> {
    let (s, e) = span;
    let text = &hay[s..e];
    match kind {
        Check::None => Some(span),
        Check::Email => email(text)
            .filter(|&lead| lead > 0 || !continues_local_part(hay, s))
            .filter(|_| !is_url_password(hay, s))
            .map(|lead| (s + lead, e)),
        Check::PhoneE164 => e164(text).map(|len| (s, s + len)),
        Check::PhoneNanp => matches!(digit_count(text), 10 | 11).then_some(span),
        Check::Ssn => ssn(text).then_some(span),
        Check::Card => card(text).map(|len| (s, s + len)),
        Check::Iban => iban(text).map(|len| (s, s + len)),
        Check::Ipv4 => std::str::from_utf8(text)
            .ok()
            .and_then(|t| t.parse::<Ipv4Addr>().ok())
            .map(|_| span),
        Check::Ipv6 => ipv6(text).map(|len| (s, s + len)),
        Check::KeyBody => key_body(text).then_some(span),
    }
}

fn digit_count(text: &[u8]) -> usize {
    text.iter().filter(|b| b.is_ascii_digit()).count()
}

/// Leading dots are not part of an address; `..` and a dot right before `@` reject it.
/// Returns how many leading bytes to drop.
fn email(text: &[u8]) -> Option<usize> {
    let lead = text.iter().take_while(|&&b| b == b'.').count();
    let at = text.iter().position(|&b| b == b'@')?;
    let local = &text[lead..at];
    if local.is_empty() || local.ends_with(b".") || local.windows(2).any(|w| w == b"..") {
        return None;
    }
    Some(lead)
}

/// A match whose left neighbour could belong to an address is a fragment of a rejected one.
fn continues_local_part(hay: &[u8], start: usize) -> bool {
    start > 0 && (hay[start - 1].is_ascii_alphanumeric() || b"_%+-".contains(&hay[start - 1]))
}

/// Bytes before an email candidate `is_url_password` reads (a stream keeps more as context).
pub(crate) const URL_LOOKBACK: usize = 512;

/// Inside a URL's userinfo with a password (`scheme://` user `:` password `@` host) the text is
/// a password, not an email's local part; URL_CREDENTIALS reports it. Walks back over userinfo
/// bytes to `://` and needs a `:` on the way. `mailto:x@y` has no `//`, so it stays an email.
fn is_url_password(hay: &[u8], start: usize) -> bool {
    let from = start.saturating_sub(URL_LOOKBACK);
    let back = &hay[from..start];
    let run = back
        .iter()
        .rev()
        .take_while(|b| !(b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@')))
        .count();
    let userinfo = &back[back.len() - run..];
    let before = &back[..back.len() - run];
    before.ends_with(b"://") && userinfo.contains(&b':')
}

/// E.164: the longest prefix ending at a digit group of 2+ digits with 8-15 digits in all
/// (numbers that follow a phone are not part of it).
fn e164(text: &[u8]) -> Option<usize> {
    let mut best = None;
    let (mut digits, mut group) = (0, 0);
    for (i, &b) in text.iter().enumerate() {
        if b.is_ascii_digit() {
            digits += 1;
            group += 1;
            let group_end = text.get(i + 1).is_none_or(|n| !n.is_ascii_digit());
            if group_end && group >= 2 && (8..=15).contains(&digits) && cut_ok(text, i + 1) {
                best = Some(i + 1);
            }
        } else {
            group = 0;
        }
    }
    best
}

/// `ddd-dd-dddd`: area not 000 or 666, group not 00, serial not 0000, not one repeated digit.
/// Areas 9xx pass: they are ITINs, which are PII too.
fn ssn(text: &[u8]) -> bool {
    let d: Vec<u8> = text
        .iter()
        .filter(|b| b.is_ascii_digit())
        .copied()
        .collect();
    if d.len() != 9 {
        return false;
    }
    let area = &d[0..3];
    !(area == b"000"
        || area == b"666"
        || &d[3..5] == b"00"
        || &d[5..9] == b"0000"
        || d.iter().all(|&x| x == d[0]))
}

/// A place to cut a trimmed match: its end, or before a space (never inside a dashed or dotted
/// number, whose neighbour rule would then reject the whole match).
fn cut_ok(text: &[u8], at: usize) -> bool {
    at == text.len() || text[at] == b' '
}

/// A prefix ending at a digit group's end (and a valid cut) with 13-19 digits, a known IIN for
/// its length and a valid Luhn checksum. Standard lengths win (16, then 15), so a card followed
/// by a CVV or another number is not read as a 19-digit card; otherwise the longest. Returns its
/// byte length.
fn card(text: &[u8]) -> Option<usize> {
    let mut ends = Vec::new(); // (byte length, digits so far) at each group end
    let mut digits = Vec::with_capacity(text.len());
    for (i, &b) in text.iter().enumerate() {
        if b.is_ascii_digit() {
            digits.push(b - b'0');
            let group_end = text.get(i + 1).is_none_or(|n| !n.is_ascii_digit());
            if group_end {
                ends.push((i + 1, digits.len()));
            }
        }
    }
    let valid: Vec<(usize, usize)> = ends
        .into_iter()
        .filter(|&(len, n)| {
            (13..=19).contains(&n)
                && cut_ok(text, len)
                && iin_ok(&digits[..n])
                && luhn(&digits[..n])
        })
        .collect();
    let rank = |n: usize| match n {
        16 => 0,
        15 => 1,
        _ => 2,
    };
    valid
        .iter()
        .min_by_key(|&&(len, n)| (rank(n), usize::MAX - len))
        .map(|&(len, _)| len)
}

fn number(digits: &[u8], n: usize) -> u32 {
    digits[..n]
        .iter()
        .fold(0, |acc, &d| acc * 10 + u32::from(d))
}

fn iin_ok(d: &[u8]) -> bool {
    let len = d.len();
    let p2 = number(d, 2);
    let p3 = number(d, 3);
    let p4 = number(d, 4);
    match d[0] {
        4 => matches!(len, 13 | 16 | 19), // Visa
        5 => ((51..=55).contains(&p2) && len == 16) || p2 == 50 || (56..=58).contains(&p2), // Mastercard, Maestro
        2 => (2221..=2720).contains(&p4) && len == 16, // Mastercard 2-series
        3 => {
            (p2 == 34 || p2 == 37) && len == 15                                // Amex
                || ((300..=305).contains(&p3) || p2 == 36 || p2 == 38 || p2 == 39) && len >= 14 // Diners
                || (3528..=3589).contains(&p4) && len >= 16 // JCB
        }
        6 => len >= 16, // Discover, UnionPay, Maestro, RuPay
        _ => false,
    }
}

fn luhn(d: &[u8]) -> bool {
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            let x = u32::from(x);
            if i % 2 == 1 {
                let y = x * 2;
                if y > 9 {
                    y - 9
                } else {
                    y
                }
            } else {
                x
            }
        })
        .sum();
    sum % 10 == 0
}

/// IBAN length per country (ISO 13616 registry).
const IBAN_LENGTHS: &[(&[u8; 2], usize)] = &[
    (b"AD", 24),
    (b"AE", 23),
    (b"AL", 28),
    (b"AT", 20),
    (b"AZ", 28),
    (b"BA", 20),
    (b"BE", 16),
    (b"BG", 22),
    (b"BH", 22),
    (b"BR", 29),
    (b"BY", 28),
    (b"CH", 21),
    (b"CR", 22),
    (b"CY", 28),
    (b"CZ", 24),
    (b"DE", 22),
    (b"DK", 18),
    (b"DO", 28),
    (b"EE", 20),
    (b"EG", 29),
    (b"ES", 24),
    (b"FI", 18),
    (b"FO", 18),
    (b"FR", 27),
    (b"GB", 22),
    (b"GE", 22),
    (b"GI", 23),
    (b"GL", 18),
    (b"GR", 27),
    (b"GT", 28),
    (b"HR", 21),
    (b"HU", 28),
    (b"IE", 22),
    (b"IL", 23),
    (b"IQ", 23),
    (b"IS", 26),
    (b"IT", 27),
    (b"JO", 30),
    (b"KW", 30),
    (b"KZ", 20),
    (b"LB", 28),
    (b"LC", 32),
    (b"LI", 21),
    (b"LT", 20),
    (b"LU", 20),
    (b"LV", 21),
    (b"MC", 27),
    (b"MD", 24),
    (b"ME", 22),
    (b"MK", 19),
    (b"MR", 27),
    (b"MT", 31),
    (b"MU", 30),
    (b"NL", 18),
    (b"NO", 15),
    (b"PK", 24),
    (b"PL", 28),
    (b"PS", 29),
    (b"PT", 25),
    (b"QA", 29),
    (b"RO", 24),
    (b"RS", 22),
    (b"SA", 24),
    (b"SC", 31),
    (b"SE", 24),
    (b"SI", 19),
    (b"SK", 24),
    (b"SM", 27),
    (b"ST", 25),
    (b"SV", 28),
    (b"TL", 23),
    (b"TN", 24),
    (b"TR", 26),
    (b"UA", 29),
    (b"VA", 22),
    (b"VG", 24),
    (b"XK", 20),
];

/// Country length and mod-97. A candidate longer than its country's length is cut to it.
fn iban(text: &[u8]) -> Option<usize> {
    let country: &[u8] = text.get(..2)?;
    let want = IBAN_LENGTHS.iter().find(|(c, _)| &c[..] == country)?.1;
    let mut chars = Vec::with_capacity(want);
    let mut len = 0;
    for (i, &b) in text.iter().enumerate() {
        if b != b' ' {
            chars.push(b);
            if chars.len() == want {
                len = i + 1;
                break;
            }
        }
    }
    if chars.len() != want {
        return None;
    }
    // Move the first four characters to the end, letters → 10..35, then mod 97 must be 1.
    let mut rem: u32 = 0;
    for &b in chars[4..].iter().chain(&chars[..4]) {
        let v = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'A'..=b'Z' => u32::from(b - b'A') + 10,
            _ => return None,
        };
        rem = if v >= 10 {
            (rem * 100 + v) % 97
        } else {
            (rem * 10 + v) % 97
        };
    }
    (rem == 1).then_some(len)
}

/// Strict IPv6 parse; trailing `:` or `.` left by the greedy pattern are trimmed first.
fn ipv6(text: &[u8]) -> Option<usize> {
    let mut len = text.len();
    while len > 0 && matches!(text[len - 1], b':' | b'.') && !text[..len].ends_with(b"::") {
        len -= 1;
    }
    let t = std::str::from_utf8(&text[..len]).ok()?;
    if t.matches(':').count() < 2 || !t.bytes().any(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    t.parse::<Ipv6Addr>().ok().map(|_| len)
}

/// A secret's body has both letters and digits (rules out hyphenated words after `sk-`).
fn key_body(text: &[u8]) -> bool {
    let body = text
        .iter()
        .position(|&b| b == b'-' || b == b'_')
        .map_or(text, |i| &text[i + 1..]);
    body.iter().any(u8::is_ascii_digit) && body.iter().any(u8::is_ascii_alphabetic)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digits(s: &str) -> Vec<u8> {
        s.bytes()
            .filter(u8::is_ascii_digit)
            .map(|b| b - b'0')
            .collect()
    }

    #[test]
    fn luhn_and_iin_on_test_cards() {
        for c in [
            "4111111111111111",
            "5555555555554444",
            "378282246310005",
            "6011111111111117",
        ] {
            assert!(luhn(&digits(c)) && iin_ok(&digits(c)), "{c}");
        }
        assert!(!luhn(&digits("4111111111111112")));
    }

    #[test]
    fn card_trims_a_trailing_group() {
        let t = b"4111 1111 1111 1111 123";
        assert_eq!(card(t), Some(19));
    }

    #[test]
    fn iban_examples() {
        assert_eq!(iban(b"GB82 WEST 1234 5698 7654 32"), Some(27));
        assert_eq!(iban(b"DE89370400440532013000"), Some(22));
        assert_eq!(iban(b"GB82 WEST 1234 5698 7654 33"), None);
        assert_eq!(iban(b"ZZ82WEST12345698765432"), None);
    }

    #[test]
    fn ssn_rules() {
        assert!(ssn(b"987-65-4320"));
        for bad in [
            "000-12-3456",
            "666-12-3456",
            "123-00-4567",
            "123-45-0000",
            "111-11-1111",
        ] {
            assert!(!ssn(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn card_prefers_standard_length_and_clean_cuts() {
        assert_eq!(card(b"4111 1111 1111 1111 987"), Some(19));
        assert_eq!(card(b"4111-1111-1111-1111 987"), Some(19));
    }

    #[test]
    fn e164_never_cuts_inside_a_dashed_number() {
        assert_eq!(e164(b"+1 (212) 555-0123 4111-1111"), Some(17));
    }

    #[test]
    fn e164_drops_trailing_numbers() {
        assert_eq!(e164(b"+44 20 7946 0958 2026"), Some(16));
        assert_eq!(e164(b"+44 20 7946 0958 3"), Some(16));
        assert_eq!(e164(b"+1 212"), None);
    }

    #[test]
    fn url_password_detection() {
        let hay = b"postgres://app:FAKE!pass9@db.example.com";
        assert!(is_url_password(hay, 20));
        assert!(!is_url_password(b"mailto:help@example.com", 7));
    }

    #[test]
    fn ipv6_trims_and_rejects() {
        assert_eq!(ipv6(b"2001:db8::1:"), Some(11));
        assert_eq!(ipv6(b"2001:db8::"), Some(10));
        assert_eq!(ipv6(b"12:30:45"), None);
        assert_eq!(ipv6(b"00:1A:2B:3C:4D:5E"), None);
    }
}
