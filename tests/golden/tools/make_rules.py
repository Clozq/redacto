"""Source of truth for `rules_cases.jsonl`: custom rules, dictionaries, allow-lists, caller spans.

Cases are written by hand: (config, text, [(entity, exact substring, score)], options). Offsets
are found by locating each substring in order, never by running redacto; caller spans in
`options["spans"]` are located the same way. Regenerate with
`python3 tests/golden/tools/make_rules.py`; a test checks the committed file matches.
All values are synthetic (D-09).
"""

import json
import sys
from pathlib import Path
from typing import Any

Span = tuple[str, str, float]
Case = tuple[dict[str, Any], str, list[Span], dict[str, Any]]

CUST = {"rules": [{"name": "customer id", "entity": "CUSTOMER_ID", "pattern": r"\bCUST-\d{6}\b"}]}
STAFF = {
    "dictionaries": [
        {"name": "staff", "entity": "PERSON", "terms": ["Ada Lovelace", "Ada", "Grace Hopper"]}
    ]
}

CASES: list[Case] = [
    (
        CUST,
        "Order CUST-123456 (not CUST-1234567) for jane@example.com",
        [("CUSTOMER_ID", "CUST-123456", 0.85), ("EMAIL_ADDRESS", "jane@example.com", 1.0)],
        {},
    ),
    (CUST, "Ünïcödé 😀 CUST-000042 😀", [("CUSTOMER_ID", "CUST-000042", 0.85)], {}),
    (
        {
            "rules": [
                {
                    "name": "ticket",
                    "entity": "TICKET_ID",
                    "pattern": r"ticket\s*#(\d{4,})",
                    "group": 1,
                    "ignore_case": True,
                    "score": 0.6,
                }
            ]
        },
        "see Ticket #20261 and ticket #12",
        [("TICKET_ID", "20261", 0.6)],
        {},
    ),
    (
        STAFF,
        "Ada Lovelace, Adam, ADA and grace hopper.",
        [
            ("PERSON", "Ada Lovelace", 0.85),
            ("PERSON", "ADA", 0.85),
            ("PERSON", "grace hopper", 0.85),
        ],
        {},
    ),
    (
        {"dictionaries": [{"name": "n", "entity": "PERSON", "terms": ["John", "John Smith"]}]},
        "John Smithson",
        [("PERSON", "John", 0.85)],
        {},
    ),
    (
        {"allow": ["support@example.com", "+1 212 555 0100"]},
        "SUPPORT@example.com or (212) 555-0100 or jane@example.com",
        [("EMAIL_ADDRESS", "jane@example.com", 1.0)],
        {},
    ),
    (
        {"disable": ["IP_ADDRESS"]},
        "203.0.113.9 jane@example.com",
        [("EMAIL_ADDRESS", "jane@example.com", 1.0)],
        {},
    ),
    (
        {},
        "Grace Hopper wrote to jane@example.com",
        [("PERSON", "Grace Hopper", 0.9), ("EMAIL_ADDRESS", "jane@example.com", 1.0)],
        {"spans": [("PERSON", "Grace Hopper", 0.9)]},
    ),
    (
        STAFF,
        "Ada Lovelace says hi",
        # A span inside a longer finding never shrinks what is covered.
        [("PERSON", "Ada Lovelace", 0.85)],
        {"spans": [("PERSON", "Ada", 0.95)]},
    ),
    (
        {},
        "see https://admin:FAKEpass9@db.example.com/x",
        [("URL_CREDENTIALS", "admin:FAKEpass9", 0.95)],
        {"spans": [("PERSON", "admin", 1.0)]},
    ),
    (
        {"rules": [{"name": "pin", "entity": "PIN", "pattern": r"\b\d{4}\b", "score": 0.9}]},
        "call 212-555-0100 now",
        # The PIN rule's "0100" (0.9) lies inside the phone (0.75): the phone covers it all.
        [("PHONE_NUMBER", "212-555-0100", 0.75)],
        {},
    ),
    (
        {},
        "Grace Hopper wrote to jane@example.com",
        [("PERSON", "Grace Hopper", 0.9)],
        {"spans": [("PERSON", "Grace Hopper", 0.9)], "entities": ["PERSON"]},
    ),
    (
        {"allow": ["grace hopper"]},
        "Grace Hopper wrote",
        [],
        {"spans": [("PERSON", "Grace Hopper", 0.9)]},
    ),
]


def locate(text: str, spans: list[Span]) -> list[list[Any]]:
    out: list[list[Any]] = []
    pos = 0
    for entity, value, score in spans:
        start = text.index(value, pos)
        end = start + len(value)
        out.append([entity, start, end, score])
        pos = end
    return out


def render() -> str:
    lines = []
    for config, text, found, options in CASES:
        inp: dict[str, Any] = {"config": config, "text": text}
        if "spans" in options:
            inp["extra_spans"] = locate(text, options["spans"])
        if "entities" in options:
            inp["entities"] = options["entities"]
        case = {"fn": "analyze_config", "input": inp, "expected": locate(text, found)}
        lines.append(json.dumps(case, ensure_ascii=False))
    return "\n".join(lines) + "\n"


def main() -> None:
    out = Path(__file__).resolve().parents[1] / "rules_cases.jsonl"
    out.write_text(render(), encoding="utf-8")
    sys.stdout.write(f"wrote {len(CASES)} cases\n")


if __name__ == "__main__":
    main()
