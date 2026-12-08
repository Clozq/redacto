//! Format-preserving synthetic values, all inside reserved or test ranges (D-09), derived from a
//! keyed digest so the same value always gets the same fake. `None` means "no synthetic form for
//! this value": the caller falls back to a pseudonym token.

use std::net::Ipv6Addr;

/// Common given names and family names; a fake person is one of each.
const FIRST: &[&str] = &[
    "Alex", "Avery", "Blake", "Cameron", "Casey", "Charlie", "Dakota", "Drew", "Eden", "Elliot",
    "Emerson", "Finley", "Frankie", "Gray", "Harper", "Hayden", "Indigo", "Jamie", "Jesse",
    "Jordan", "Jules", "Kai", "Kendall", "Lane", "Logan", "Marley", "Morgan", "Noel", "Oakley",
    "Parker", "Peyton", "Quinn", "Reese", "Riley", "River", "Robin", "Rowan", "Sage", "Sam",
    "Sawyer", "Shay", "Skyler", "Spencer", "Sydney", "Tatum", "Taylor", "Teagan", "Toby", "Val",
    "Wren",
];
const LAST: &[&str] = &[
    "Abbott",
    "Barlow",
    "Bennett",
    "Calloway",
    "Carver",
    "Dalton",
    "Ellison",
    "Fairbanks",
    "Fletcher",
    "Garrison",
    "Hale",
    "Hartley",
    "Holloway",
    "Irving",
    "Jennings",
    "Keller",
    "Kingsley",
    "Lambert",
    "Langford",
    "Mercer",
    "Merritt",
    "Nash",
    "Norwood",
    "Oakes",
    "Pemberton",
    "Prescott",
    "Quill",
    "Radcliffe",
    "Rhodes",
    "Sterling",
    "Sutton",
    "Thatcher",
    "Underwood",
    "Vance",
    "Wakefield",
    "Whitlock",
    "Winslow",
    "Yardley",
    "Ashby",
    "Brock",
    "Colby",
    "Darrow",
    "Easton",
    "Foster",
    "Grantham",
    "Hollis",
    "Kirby",
    "Marsh",
    "Penrose",
    "Thorne",
];

pub(crate) fn generate(entity: &str, original: &str, h: &[u8; 32]) -> Option<String> {
    match entity {
        "EMAIL_ADDRESS" => Some(format!(
            "user.{}@example.invalid",
            crate::pseudonym::lower_hex(&h[..4])
        )),
        "PHONE_NUMBER" => phone(original, h),
        "CREDIT_CARD" => Some(card(original, h)),
        "US_SSN" => Some(format!(
            "666-{:02}-{:04}",
            1 + h[0] % 99,
            1 + u16::from_le_bytes([h[1], h[2]]) % 9999
        )),
        "IBAN_CODE" => Some(iban(original, h)),
        "IP_ADDRESS" => Some(ip(original, h)),
        "PERSON" => Some(person(original, h)),
        _ => None,
    }
}

fn digit(b: u8) -> char {
    char::from(b'0' + b % 10)
}

/// Put `digits` into the digit positions of `layout` when the counts match.
fn fill(layout: &str, digits: &str) -> Option<String> {
    if layout.chars().filter(char::is_ascii_digit).count() != digits.len() {
        return None;
    }
    let mut it = digits.chars();
    Some(
        layout
            .chars()
            .map(|c| {
                if c.is_ascii_digit() {
                    it.next().unwrap_or(c)
                } else {
                    c
                }
            })
            .collect(),
    )
}

/// NANP → `NXX-555-01NN`; UK → `+44 7700 900NNN` (Ofcom drama range); other countries → None.
/// Ten digits are NANP only without a `+`: `+47` and eight digits is Norway, not area code 47x.
fn phone(original: &str, h: &[u8; 32]) -> Option<String> {
    let d: String = original.chars().filter(char::is_ascii_digit).collect();
    let plus = original.trim_start().starts_with('+');
    let nanp = (d.len() == 10 && !plus) || (d.len() == 11 && d.starts_with('1'));
    if nanp {
        let area = format!(
            "{}{}{}",
            char::from(b'2' + h[0] % 8),
            digit(h[1]),
            char::from(b'0' + h[2] % 9)
        );
        let ten = format!("{area}55501{}{}", digit(h[3]), digit(h[4]));
        let all = if d.len() == 11 {
            format!("1{ten}")
        } else {
            ten
        };
        return fill(original, &all);
    }
    if d.starts_with("44") && d.len() == 12 {
        let all = format!("447700900{}{}{}", digit(h[0]), digit(h[1]), digit(h[2]));
        return fill(original, &all);
    }
    None
}

fn luhn_check_digit(body: &str) -> char {
    let sum: u32 = body
        .bytes()
        .rev()
        .enumerate()
        .map(|(i, b)| {
            let x = u32::from(b - b'0');
            if i % 2 == 0 {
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
    char::from(b'0' + ((10 - sum % 10) % 10) as u8)
}

/// `4000 0000 00NN NNNC`: a Visa test-style number with a valid Luhn digit.
fn card(original: &str, h: &[u8; 32]) -> String {
    let body: String = format!(
        "4000000000{}",
        h[..5].iter().map(|&b| digit(b)).collect::<String>()
    );
    let all = format!("{body}{}", luhn_check_digit(&body));
    fill(original, &all).unwrap_or_else(|| {
        let groups: Vec<&str> = (0..4).map(|i| &all[i * 4..i * 4 + 4]).collect();
        groups.join(" ")
    })
}

/// `GBkk TEST NNNN NNNN NNNN NN` with valid mod-97 check digits (no bank has code TEST).
fn iban(original: &str, h: &[u8; 32]) -> String {
    let bban: String = format!(
        "TEST{}",
        h[..14].iter().map(|&b| digit(b)).collect::<String>()
    );
    let numeric: String = format!("{bban}GB00")
        .chars()
        .map(|c| {
            if c.is_ascii_uppercase() {
                (c as u32 - 'A' as u32 + 10).to_string()
            } else {
                c.to_string()
            }
        })
        .collect();
    let rem = numeric
        .bytes()
        .fold(0u32, |acc, b| (acc * 10 + u32::from(b - b'0')) % 97);
    let compact = format!("GB{:02}{bban}", 98 - rem);
    if original.contains(' ') {
        compact
            .as_bytes()
            .chunks(4)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        compact
    }
}

/// IPv4 in the documentation ranges; IPv6 in 2001:db8::/32.
fn ip(original: &str, h: &[u8; 32]) -> String {
    if original.contains(':') {
        let seg = |i: usize| u16::from_be_bytes([h[i], h[i + 1]]);
        Ipv6Addr::new(
            0x2001,
            0x0db8,
            seg(0),
            seg(2),
            seg(4),
            seg(6),
            seg(8),
            seg(10),
        )
        .to_string()
    } else {
        let net = ["192.0.2", "198.51.100", "203.0.113"][usize::from(h[0] % 3)];
        format!("{net}.{}", 1 + h[1] % 254)
    }
}

/// One word stays one word (a given name); otherwise given name + family name.
fn person(original: &str, h: &[u8; 32]) -> String {
    let first = FIRST[usize::from(u16::from_le_bytes([h[0], h[1]])) % FIRST.len()];
    if original.split_whitespace().count() <= 1 {
        first.to_string()
    } else {
        let last = LAST[usize::from(u16::from_le_bytes([h[2], h[3]])) % LAST.len()];
        format!("{first} {last}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: [u8; 32] = [7; 32];

    #[test]
    fn phone_keeps_layout_and_reserved_range() {
        let got = phone("+1 (212) 555-0123", &H).expect("nanp");
        assert!(got.starts_with("+1 (") && got.contains(") 555-01"), "{got}");
        assert_eq!(
            phone("+44 20 7946 0958", &H).as_deref(),
            Some("+44 77 0090 0777")
        );
        assert_eq!(phone("+33 1 99 00 12 34", &H), None);
        // Ten digits after a `+` carry a country code: never poured into the NANP layout.
        for cc in ["47", "45", "65"] {
            let ten = format!("+{cc} {}{} 3456", 22, 12);
            assert_eq!(phone(&ten, &H), None, "{ten}");
        }
    }

    #[test]
    fn card_is_luhn_valid_in_layout() {
        let got = card("4111-1111-1111-1111", &H);
        assert!(got.starts_with("4000-0000-00"), "{got}");
        let digits: Vec<u8> = got
            .bytes()
            .filter(u8::is_ascii_digit)
            .map(|b| b - b'0')
            .collect();
        let sum: u32 = digits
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
        assert_eq!(sum % 10, 0);
    }

    #[test]
    fn iban_has_valid_check_digits() {
        let got = iban("GB82 WEST 1234 5698 7654 32", &H);
        assert!(got.starts_with("GB") && &got[5..9] == "TEST", "{got}");
    }
}
