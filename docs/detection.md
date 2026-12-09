# What redacto detects and what it misses

redacto's built-in detectors are patterns with checks (checksums, ranges, edges), not a language
model. They find well-formed values of the types below and nothing else. Anything not listed is
not detected unless you add a rule, a dictionary, or spans from your own model.

| Entity | Formats | Checks |
|---|---|---|
| EMAIL_ADDRESS | `name@example.com`, ASCII local part | no `..`, no dot before `@`; not the password of URL credentials |
| PHONE_NUMBER | international with `+` and a country code (spaces, dots, dashes, brackets allowed); North American 10 digits with separators, optional leading `1` | digit count; not inside longer numbers |
| CREDIT_CARD | 13-19 digits, plain or grouped by spaces or dashes (Amex 4-6-5) | Luhn checksum |
| US_SSN | `ddd-dd-dddd` with dashes | no area 000 or 666, no group 00, no serial 0000, not all one digit |
| IBAN_CODE | country, check digits, then the account, compact or in groups of 4 | length per country, mod-97 checksum |
| IP_ADDRESS | IPv4 dotted quad; IPv6, compressed forms included | each octet 0-255; valid IPv6 |
| API_KEY | AWS key ids (`AKIA`, `ASIA`) and `aws_secret_access_key = ...`; OpenAI `sk-...`; GitHub `ghp_`, `github_pat_`; Stripe `sk_`/`rk_` live and test; Slack `xox?-` tokens and webhook URLs; Google `AIza` keys | prefix and length; key-body shape |
| JWT | three base64url parts starting `eyJ` | structure |
| PRIVATE_KEY | PEM blocks from `-----BEGIN ... PRIVATE KEY-----` to the matching `END` | whole block |
| URL_CREDENTIALS | the `user:FAKEpass` in `https://user:FAKEpass@example.com` | userinfo only |

Every value is reported once: a span inside another is dropped and partial overlaps are trimmed,
so nothing detected stays visible.

## Found and missed, checked

The examples below run in the test suite, so this page fails the checks when a claim stops
being true. All values are synthetic.

```python
import redacto

found = {
    "EMAIL_ADDRESS": "jane@example.com",
    "PHONE_NUMBER": "+44 7700 900123",
    "CREDIT_CARD": "4111 1111 1111 1111",
    "US_SSN": "987-65-4321",
    "IBAN_CODE": "GB82 WEST 1234 5698 7654 32",
    "IP_ADDRESS": "2001:db8::1",
    "API_KEY": "AKIAFAKE000000000000",
    "JWT": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FAKEsignature_abc",
    "PRIVATE_KEY": "-----BEGIN PRIVATE KEY-----\nFAKEFAKEFAKE\n-----END PRIVATE KEY-----",
}
for entity, value in found.items():
    text = f"value {value} here"
    assert [(r.entity_type, text[r.start : r.end]) for r in redacto.analyze(text)] == [
        (entity, value)
    ], entity
assert [r.entity_type for r in redacto.analyze("call (212) 555-0142")] == ["PHONE_NUMBER"]
url = "see https://admin:FAKEpass9@db.example.com/x"
assert [(r.entity_type, url[r.start : r.end]) for r in redacto.analyze(url)] == [
    ("URL_CREDENTIALS", "admin:FAKEpass9")
]

missed = [
    "Ada Quill lives at 12 Example Street, Springfield",  # names and addresses: no NER model
    "born on 1990-04-01",  # dates
    "ssn 987654321",  # an SSN without dashes
    "call 020 7946 0123",  # a national number without +
    "mail zoë@example.org",  # a non-ASCII local part
    "password=FAKEhunter2",  # a password with no known prefix
    "token FAKE9f8e7d6c5b4a3f2e1d0c",  # a generic token
    "NI number QQ 12 34 56 C",  # national IDs other than the US SSN
    "card 4111 1111 1111 1112",  # fails the Luhn check (by design)
]
for text in missed:
    assert redacto.analyze(text) == [], text
```

## Covering the gaps

- Names and other free text: pass your NER model's spans with `extra_spans=` (adapters for
  spaCy and GLiNER in `redacto.integrations.ner`), or list known names as a dictionary.
- Your own identifiers, tokens or national IDs: a regex rule in the config.
- Values you must keep: the config's `allow` list.

See the [README](../README.md#custom-rules-dictionaries-and-allow-lists) for the config, and the
[benchmark](../BENCHMARK.md) for measured accuracy and its caveats.
