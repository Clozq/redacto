"""Source of truth for the `analyze_*.jsonl` golden files.

Cases are written by hand: (text, [(entity, exact substring)], options). Offsets are found by
locating each substring (in order), never by running redacto. Regenerate with
`python3 tests/golden/tools/make_analyze.py`; a test checks the committed files match.
All values are synthetic (D-09).
"""

import json
import sys
from pathlib import Path
from typing import Any

SCORES = {
    "PRIVATE_KEY": 1.0,
    "JWT": 0.95,
    "API_KEY": 1.0,
    "URL_CREDENTIALS": 0.95,
    "EMAIL_ADDRESS": 1.0,
    "IBAN_CODE": 1.0,
    "CREDIT_CARD": 1.0,
    "US_SSN": 0.85,
    "PHONE_NUMBER": 0.75,
    "IP_ADDRESS": 0.95,
}

Case = tuple[str, list[tuple[str, str]], dict[str, Any]]

CASES: dict[str, list[Case]] = {
    "email": [
        ("contact jane.doe@example.com today", [("EMAIL_ADDRESS", "jane.doe@example.com")], {}),
        (
            "Mail: ADMIN+ops@mail.example.org.",
            [("EMAIL_ADDRESS", "ADMIN+ops@mail.example.org")],
            {},
        ),
        ("..lead.dots@example.net", [("EMAIL_ADDRESS", "lead.dots@example.net")], {}),
        ("mailto:help@example.com", [("EMAIL_ADDRESS", "help@example.com")], {}),
        ("not emails: user@localhost, a@b.c, @example.com", [], {}),
    ],
    "phone": [
        ("call +1 212-555-0123 now", [("PHONE_NUMBER", "+1 212-555-0123")], {}),
        ("office (212) 555-0199.", [("PHONE_NUMBER", "(212) 555-0199")], {}),
        ("uk +44 20 7946 0958", [("PHONE_NUMBER", "+44 20 7946 0958")], {}),
        ("dots 212.555.0142 ok", [("PHONE_NUMBER", "212.555.0142")], {}),
        ("order 2125550123 and 555-0123 at 12:30", [], {}),
        ("+44 20 7946 0958 2026-12-08 10:20", [("PHONE_NUMBER", "+44 20 7946 0958")], {}),
        ("+44 20 7946 0958 3 times", [("PHONE_NUMBER", "+44 20 7946 0958")], {}),
        (
            "+1 (212) 555-0123 4111-1111-1111-1111",
            [("PHONE_NUMBER", "+1 (212) 555-0123"), ("CREDIT_CARD", "4111-1111-1111-1111")],
            {},
        ),
    ],
    "ssn": [
        ("SSN 987-65-4320 on file", [("US_SSN", "987-65-4320")], {}),
        ("000-12-3456 666-12-3456 123-00-4567 123-45-0000 111-11-1111", [], {}),
    ],
    "card": [
        ("card 4111 1111 1111 1111 exp", [("CREDIT_CARD", "4111 1111 1111 1111")], {}),
        ("4111-1111-1111-1111", [("CREDIT_CARD", "4111-1111-1111-1111")], {}),
        ("Amex 3782 822463 10005.", [("CREDIT_CARD", "3782 822463 10005")], {}),
        ("pan=5555555555554444;", [("CREDIT_CARD", "5555555555554444")], {}),
        ("4111 1111 1111 1111 123", [("CREDIT_CARD", "4111 1111 1111 1111")], {}),
        ("bad 4111 1111 1111 1112, 1234567890123456, 41111111111111110000", [], {}),
        (
            "x 4111-1111-1111-1111 987-65-4320 and 4111 1111 1111 1111 123",
            [
                ("CREDIT_CARD", "4111-1111-1111-1111"),
                ("US_SSN", "987-65-4320"),
                ("CREDIT_CARD", "4111 1111 1111 1111"),
            ],
            {},
        ),
        (
            "cards 4111 1111 1111 1111 4242 4242 4242 4242",
            [("CREDIT_CARD", "4111 1111 1111 1111"), ("CREDIT_CARD", "4242 4242 4242 4242")],
            {},
        ),
    ],
    "iban": [
        (
            "IBAN GB82 WEST 1234 5698 7654 32 please",
            [("IBAN_CODE", "GB82 WEST 1234 5698 7654 32")],
            {},
        ),
        ("DE89370400440532013000", [("IBAN_CODE", "DE89370400440532013000")], {}),
        ("GB82 WEST 1234 5698 7654 33 and ZZ12 3456 7890 1234", [], {}),
        (
            "BE68 5390 0754 7034 DE89 3704 0044 0532 0130 00",
            [("IBAN_CODE", "BE68 5390 0754 7034"), ("IBAN_CODE", "DE89 3704 0044 0532 0130 00")],
            {},
        ),
    ],
    "ip": [
        ("from 203.0.113.42:8080", [("IP_ADDRESS", "203.0.113.42")], {}),
        ("v6 2001:db8::8a2e:370:7334 ok", [("IP_ADDRESS", "2001:db8::8a2e:370:7334")], {}),
        ("loopback ::1.", [("IP_ADDRESS", "::1")], {}),
        ("1.2.3.4.5 v10.0.0.1 999.1.1.1 12:30:45 00:1A:2B:3C:4D:5E std::vector", [], {}),
        (
            "ip:2001:db8::1 and 2001:db8::5: refused",
            [("IP_ADDRESS", "2001:db8::1"), ("IP_ADDRESS", "2001:db8::5")],
            {},
        ),
    ],
    "secrets": [
        ("AWS AKIAIOSFODNN7EXAMPLE key", [("API_KEY", "AKIAIOSFODNN7EXAMPLE")], {}),
        (
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            [("API_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")],
            {},
        ),
        (
            "OPENAI_API_KEY=sk-proj-FAKE1234567890abcdefghij",
            [("API_KEY", "sk-proj-FAKE1234567890abcdefghij")],
            {},
        ),
        (
            "token ghp_FAKE0123456789abcdefghijklmnopqrstuv",
            [("API_KEY", "ghp_FAKE0123456789abcdefghijklmnopqrstuv")],
            {},
        ),
        ("stripe sk_test_FAKE1234567890abcdef", [("API_KEY", "sk_test_FAKE1234567890abcdef")], {}),
        ("slack xoxb-FAKE-1234567890-abcdef", [("API_KEY", "xoxb-FAKE-1234567890-abcdef")], {}),
        (
            "google AIzaFAKE_EXAMPLE_0123456789abcdefghijkl",
            [("API_KEY", "AIzaFAKE_EXAMPLE_0123456789abcdefghijkl")],
            {},
        ),
        (
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FAKEsignature_abc",
            [("JWT", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FAKEsignature_abc")],
            {},
        ),
        (
            "key:\n-----BEGIN PRIVATE KEY-----\nFAKEFAKEFAKE\n-----END PRIVATE KEY-----\n",
            [
                (
                    "PRIVATE_KEY",
                    "-----BEGIN PRIVATE KEY-----\nFAKEFAKEFAKE\n-----END PRIVATE KEY-----",
                )
            ],
            {},
        ),
        (
            "db postgres://app:FAKEpass123@db.example.com:5432/x",
            [("URL_CREDENTIALS", "app:FAKEpass123")],
            {},
        ),
        (
            "postgres://app:FAKE!pass9@db.example.com",
            [("URL_CREDENTIALS", "app:FAKE!pass9")],
            {},
        ),
        ("redis://:FAKEpw9@cache.example.com", [("URL_CREDENTIALS", ":FAKEpw9")], {}),
        ("a task-list-for-the-project-is-here and risk-assessment-documentation-v2", [], {}),
        ("-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----", [], {}),
    ],
    "mixed": [
        (
            "Ünïcödé 😀 jane@example.com 😀 4111111111111111",
            [("EMAIL_ADDRESS", "jane@example.com"), ("CREDIT_CARD", "4111111111111111")],
            {},
        ),
        (
            "user jane@example.com from 203.0.113.9",
            [("IP_ADDRESS", "203.0.113.9")],
            {"entities": ["IP_ADDRESS"]},
        ),
        (
            "212-555-0123 jane@example.com",
            [("EMAIL_ADDRESS", "jane@example.com")],
            {"score_threshold": 0.9},
        ),
        ("", [], {}),
    ],
}


def expected(text: str, spans: list[tuple[str, str]]) -> list[list[Any]]:
    out: list[list[Any]] = []
    pos = 0
    for entity, value in spans:
        start = text.index(value, pos)
        end = start + len(value)
        out.append([entity, start, end, SCORES[entity]])
        pos = end
    return out


def render(name: str) -> str:
    lines = []
    for text, spans, options in CASES[name]:
        case = {
            "fn": "analyze",
            "input": {"text": text, **options},
            "expected": expected(text, spans),
        }
        lines.append(json.dumps(case, ensure_ascii=False))
    return "\n".join(lines) + "\n"


def main() -> None:
    out = Path(__file__).resolve().parents[1]
    for name in CASES:
        (out / f"analyze_{name}.jsonl").write_text(render(name), encoding="utf-8")
    sys.stdout.write(f"wrote {len(CASES)} files\n")


if __name__ == "__main__":
    main()
