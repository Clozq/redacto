"""Source of truth for `tests/golden/redact_cases.jsonl`.

For every operator except `synthetic`, the expected output is computed here, independently of
redacto's Rust code: spans come from `redacto.analyze` (tested by the analyze goldens), and the
replacement follows the spec, with pseudonyms and hashes from the `blake3` package:
    key = BLAKE3.derive_key("redacto 2026-12 pseudonym key v1", secret)
    hex = BLAKE3.keyed_hash(key, entity + NUL + normalized value)
Synthetic values have no independent generator; those cases (`"locked": True` in CASES below) take
their expected output from redacto itself, so any change shows up as a diff.
Needs the dev dependency `blake3`.
Regenerate: `uv run python tests/golden/tools/make_redact.py`.
"""

import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any

import blake3
import redacto

CONTEXT = "redacto 2026-12 pseudonym key v1"
KEY = "FAKE-golden-key"
TEXT = "Ünï contact Jane@Example.com or jane@example.com, +1 212-555-0123, card 4111 1111 1111 1111"

CASES: list[dict[str, Any]] = [
    {"text": TEXT, "operators": None},
    {"text": TEXT, "operators": {"DEFAULT": {"type": "replace", "new_value": "[REDACTED]"}}},
    {"text": TEXT, "operators": {"CREDIT_CARD": {"type": "redact"}, "DEFAULT": {"type": "keep"}}},
    {"text": TEXT, "operators": {"CREDIT_CARD": {"type": "mask", "chars_to_mask": 15}}},
    {
        "text": TEXT,
        "operators": {
            "EMAIL_ADDRESS": {
                "type": "mask",
                "masking_char": "#",
                "chars_to_mask": 7,
                "from_end": True,
            }
        },
    },
    {"text": TEXT, "operators": {"DEFAULT": {"type": "pseudonym"}}},
    {"text": TEXT, "operators": {"DEFAULT": {"type": "pseudonym"}}, "hash_length": 12},
    {"text": TEXT, "operators": {"DEFAULT": {"type": "pseudonym"}}, "key": "FAKE-other-key"},
    {"text": "SSN 987-65-4320 and 987-65-4321", "operators": {"US_SSN": {"type": "hash"}}},
    {
        "text": (
            "ip 203.0.113.9 and 2001:DB8::1, iban GB82 WEST 1234 5698 7654 32, "
            "key AKIAIOSFODNN7EXAMPLE"
        ),
        "operators": {"DEFAULT": {"type": "pseudonym"}},
    },
    {
        "text": "Jane@Example.com +1 (212) 555-0123 4111-1111-1111-1111 987-65-4320 "
        "GB82 WEST 1234 5698 7654 32 203.0.113.9 2001:db8::1 AKIAIOSFODNN7EXAMPLE +44 20 7946 0958",
        "operators": {"DEFAULT": {"type": "synthetic"}},
        "locked": True,
    },
]


def normalize(entity: str, value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if entity == "EMAIL_ADDRESS":
        return value.strip().lower()
    if entity == "PHONE_NUMBER":
        return digits[1:] if len(digits) == 11 and digits.startswith("1") else digits
    if entity in ("CREDIT_CARD", "US_SSN"):
        return digits
    if entity == "IBAN_CODE":
        return "".join(value.split()).upper()
    if entity == "IP_ADDRESS":
        return str(ipaddress.ip_address(value))
    if entity in ("API_KEY", "JWT", "PRIVATE_KEY", "URL_CREDENTIALS"):
        return value
    return " ".join(value.split()).lower()


def digest(secret: str, entity: str, normalized: str, domain: str = "") -> bytes:
    """Pseudonyms: no domain. The hash operator prefixes `hash` + NUL (synthetic: `synthetic`)."""
    key = blake3.blake3(secret.encode(), derive_key_context=CONTEXT).digest()
    prefix = domain.encode() + b"\0" if domain else b""
    data = prefix + entity.encode() + b"\0" + normalized.encode()
    return blake3.blake3(data, key=key).digest()


def replacement(op: dict[str, Any], entity: str, value: str, secret: str, hash_length: int) -> str:
    kind = op["type"]
    if kind == "replace":
        new_value = op.get("new_value")
        return f"<{entity}>" if new_value is None else str(new_value)
    if kind == "redact":
        return ""
    if kind == "keep":
        return value
    if kind == "mask":
        n = min(op.get("chars_to_mask", len(value)), len(value))
        char = op.get("masking_char", "*")
        if op.get("from_end", False):
            return value[: len(value) - n] + char * n
        return char * n + value[n:]
    if kind == "hash":
        return digest(secret, entity, normalize(entity, value), domain="hash").hex()
    if kind == "pseudonym":
        h = digest(secret, entity, normalize(entity, value)).hex().upper()
        return f"<{entity}_{h[:hash_length]}>"
    raise ValueError(kind)


def expected(case: dict[str, Any]) -> dict[str, Any]:
    secret = case.get("key", KEY)
    hash_length = case.get("hash_length", 8)
    if case.get("locked"):
        session = redacto.Session(secret, hash_length=hash_length)
        r = redacto.redact(case["text"], operators=case["operators"], session=session)
        return {
            "text": r.text,
            "items": [[i.start, i.end, i.entity_type, i.text, i.operator] for i in r.items],
        }
    ops = case["operators"] or {}
    text = case["text"]
    out, items, last = "", [], 0
    for f in redacto.analyze(text):
        op = ops.get(f.entity_type, ops.get("DEFAULT", {"type": "replace"}))
        new = replacement(op, f.entity_type, text[f.start : f.end], secret, hash_length)
        out += text[last : f.start]
        items.append([len(out), len(out) + len(new), f.entity_type, new, op["type"]])
        out += new
        last = f.end
    out += text[last:]
    return {"text": out, "items": items}


def render() -> str:
    lines = []
    for case in CASES:
        inp = {"text": case["text"], "key": case.get("key", KEY)}
        if case["operators"] is not None:
            inp["operators"] = case["operators"]
        if "hash_length" in case:
            inp["hash_length"] = case["hash_length"]
        lines.append(
            json.dumps(
                {"fn": "redact", "input": inp, "expected": expected(case)}, ensure_ascii=False
            )
        )
    return "\n".join(lines) + "\n"


def main() -> None:
    out = Path(__file__).resolve().parents[1] / "redact_cases.jsonl"
    out.write_text(render(), encoding="utf-8")
    sys.stdout.write(f"wrote {len(CASES)} cases\n")


if __name__ == "__main__":
    main()
