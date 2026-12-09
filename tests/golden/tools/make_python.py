"""Source of truth for `tests/golden/python/api_cases.jsonl`: the Python-only API.

Covers `Redactor` (from_config, session, redact), `Session` restore and vault, the Presidio
compat engines and the logging filter. Spans are located by substring, replacements come from
`make_redact.replacement` (the independent blake3 formula) or are written out by hand; nothing
is computed by running redacto.
The Rust runner never reads this folder. Regenerate with
`uv run python tests/golden/tools/make_python.py`; a test checks the committed file matches.
All values are synthetic (D-09).
"""

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_redact  # noqa: E402

KEY = "FAKE-python-golden-key"
CUST = {"rules": [{"name": "customer id", "entity": "CUSTOMER_ID", "pattern": r"\bCUST-\d{6}\b"}]}

# (config, text, operators, [(entity, substring)])
REDACTOR: list[tuple[dict[str, Any], str, dict[str, Any], list[tuple[str, str]]]] = [
    (
        {**CUST, "operators": {"DEFAULT": {"type": "pseudonym"}}},
        "CUST-123456 emailed jane@example.com",
        {},
        [("CUSTOMER_ID", "CUST-123456"), ("EMAIL_ADDRESS", "jane@example.com")],
    ),
    (
        {"dictionaries": [{"name": "s", "entity": "PERSON", "terms": ["Ada Lovelace"]}]},
        "Ada Lovelace: card 4111 1111 1111 1111",
        {"PERSON": {"type": "pseudonym"}, "CREDIT_CARD": {"type": "mask", "chars_to_mask": 12}},
        [("PERSON", "Ada Lovelace"), ("CREDIT_CARD", "4111 1111 1111 1111")],
    ),
    (
        {"allow": ["support@example.com"], "operators": {"DEFAULT": {"type": "redact"}}},
        "support@example.com or jane@example.com",
        {"EMAIL_ADDRESS": {"type": "replace", "new_value": "[email]"}},
        [("EMAIL_ADDRESS", "jane@example.com")],
    ),
]

# (text redacted with pseudonyms, [(entity, value)] it holds, reply with {0}.. for their tokens)
RESTORE: list[tuple[str, list[tuple[str, str]], str]] = [
    (
        "Mail jane@example.com, card 4111 1111 1111 1111",
        [("EMAIL_ADDRESS", "jane@example.com"), ("CREDIT_CARD", "4111 1111 1111 1111")],
        "I wrote to {0} and charged {1}; {0} replied. <EMAIL_ADDRESS_00000000> is unknown.",
    ),
    ("Ünï at 203.0.113.9", [("IP_ADDRESS", "203.0.113.9")], "Host {0}{0} ok"),
]

# (text, options, [(entity, substring, score)])
PRESIDIO_ANALYZE: list[tuple[str, dict[str, Any], list[tuple[str, str, float]]]] = [
    (
        "My phone number is 212-555-0123",
        {"entities": ["PHONE_NUMBER"]},
        [("PHONE_NUMBER", "212-555-0123", 0.75)],
    ),
    (
        "mail jane@example.com, ops@example.com from 203.0.113.9",
        {"allow_list": ["ops@example.com"], "score_threshold": 0.9},
        [("EMAIL_ADDRESS", "jane@example.com", 1.0), ("IP_ADDRESS", "203.0.113.9", 0.95)],
    ),
]

# (text, [(entity, substring, score)], {entity: (operator, params)}, [(entity, substring)])
PRESIDIO_ANONYMIZE: list[Any] = [
    (
        "My phone number is 212-555-0123",
        [("PHONE_NUMBER", "212-555-0123", 0.75)],
        {},
        [("PHONE_NUMBER", "212-555-0123")],
    ),
    (
        "jane@example.com paid with 4111 1111 1111 1111",
        [("EMAIL_ADDRESS", "jane@example.com", 1.0), ("CREDIT_CARD", "4111 1111 1111 1111", 1.0)],
        {
            "DEFAULT": ("redact", {}),
            "CREDIT_CARD": ("mask", {"masking_char": "*", "chars_to_mask": 12, "from_end": False}),
        },
        [("EMAIL_ADDRESS", "jane@example.com"), ("CREDIT_CARD", "4111 1111 1111 1111")],
    ),
    (
        "id jane@example.com",
        [("EMAIL_ADDRESS", "jane@example.com", 1.0)],
        {"EMAIL_ADDRESS": ("hash", {"hash_type": "sha256"})},
        [("EMAIL_ADDRESS", "jane@example.com")],
    ),
    (
        "keep jane@example.com, drop 203.0.113.9",
        [("EMAIL_ADDRESS", "jane@example.com", 1.0), ("IP_ADDRESS", "203.0.113.9", 0.95)],
        {"EMAIL_ADDRESS": ("keep", {}), "IP_ADDRESS": ("replace", {"new_value": "[ip]"})},
        [("EMAIL_ADDRESS", "jane@example.com"), ("IP_ADDRESS", "203.0.113.9")],
    ),
]


def presidio_new(name: str, params: dict[str, Any], entity: str, value: str) -> str:
    """Presidio's documented operator behaviour, written out independently."""
    if name == "replace":
        return str(params.get("new_value", f"<{entity}>"))
    if name == "redact":
        return ""
    if name == "keep":
        return value
    if name == "hash":
        return hashlib.new(params.get("hash_type", "sha256"), value.encode()).hexdigest()
    if name == "mask":
        n = min(params["chars_to_mask"], len(value))
        char = params["masking_char"]
        return value[: len(value) - n] + char * n if params["from_end"] else char * n + value[n:]
    raise ValueError(name)


# (msg, args, fields, expected message, expected fields)
LOGGING: list[Any] = [
    ("user %s signed in", ["jane@example.com"], {}, "user <EMAIL_ADDRESS> signed in", {}),
    (
        "user jane@example.com from 203.0.113.9",
        [],
        {},
        "user <EMAIL_ADDRESS> from <IP_ADDRESS>",
        {},
    ),
    (
        "payload",
        [],
        {"payload": {"to": ["jane@example.com"], "n": 3}},
        "payload",
        {"payload": {"to": ["<EMAIL_ADDRESS>"], "n": 3}},
    ),
    ("bad %d format", ["jane@example.com"], {}, "bad %d format <EMAIL_ADDRESS>", {}),
]


def spans(text: str, found: list[tuple[str, str]]) -> list[tuple[str, int, int]]:
    out, pos = [], 0
    for entity, value in found:
        start = text.index(value, pos)
        out.append((entity, start, start + len(value)))
        pos = start + len(value)
    return out


def rebuild(text: str, pieces: list[tuple[str, int, int, str, str]]) -> dict[str, Any]:
    out, items, last = "", [], 0
    for entity, start, end, new, op in pieces:
        out += text[last:start]
        items.append([len(out), len(out) + len(new), entity, new, op])
        out += new
        last = end
    return {"text": out + text[last:], "items": items}


def redactor_case(config: Any, text: str, ops: Any, found: Any) -> dict[str, Any]:
    merged = {**config.get("operators", {}), **ops}
    default = merged.get("DEFAULT", {"type": "replace"})
    pieces = []
    for entity, start, end in spans(text, found):
        op = merged.get(entity, default)
        new = make_redact.replacement(op, entity, text[start:end], KEY, 8)
        pieces.append((entity, start, end, new, op["type"]))
    inp = {"config": config, "key": KEY, "text": text, "operators": ops or None}
    return {"fn": "redactor_redact", "input": inp, "expected": rebuild(text, pieces)}


def render() -> str:
    cases: list[dict[str, Any]] = [redactor_case(*c) for c in REDACTOR]
    pseudonym = {"type": "pseudonym"}
    for text, values, reply in RESTORE:
        tokens = [make_redact.replacement(pseudonym, e, v, KEY, 8) for e, v in values]
        restored = reply.format(*(v for _, v in values))
        inp = {"key": KEY, "text": text, "reply": reply.format(*tokens)}
        cases.append({"fn": "session_restore", "input": inp, "expected": restored})
    for text, options, found in PRESIDIO_ANALYZE:
        located = spans(text, [(e, v) for e, v, _ in found])
        expected = [
            [e, s, t, score] for (e, s, t), (_, _, score) in zip(located, found, strict=True)
        ]
        cases.append(
            {"fn": "presidio_analyze", "input": {"text": text, **options}, "expected": expected}
        )
    for text, results, ops, out in PRESIDIO_ANONYMIZE:
        located = spans(text, [(e, v) for e, v, _ in results])
        inp = {
            "text": text,
            "results": [[e, s, t, r[2]] for (e, s, t), r in zip(located, results, strict=True)],
            "operators": {k: [name, params] for k, (name, params) in ops.items()},
        }
        pieces = []
        for entity, start, end in spans(text, out):
            name, params = ops.get(entity, ops.get("DEFAULT", ("replace", {})))
            new = presidio_new(name, params, entity, text[start:end])
            pieces.append((entity, start, end, new, name))
        cases.append({"fn": "presidio_anonymize", "input": inp, "expected": rebuild(text, pieces)})
    for msg, args, fields, message, out_fields in LOGGING:
        inp = {"msg": msg, "args": args, "fields": fields}
        cases.append(
            {
                "fn": "logging_filter",
                "input": inp,
                "expected": {"msg": message, "fields": out_fields},
            }
        )
    return "".join(json.dumps(c, ensure_ascii=False) + "\n" for c in cases)


def main() -> None:
    out = Path(__file__).resolve().parents[1] / "python" / "api_cases.jsonl"
    out.write_text(render(), encoding="utf-8")
    sys.stdout.write(f"wrote {out.name}\n")


if __name__ == "__main__":
    main()
