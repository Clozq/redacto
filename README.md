# redacto

Fast, deterministic PII and secrets redaction for Python, with a Rust core.

> Early development. Nothing here is released yet.

What it will do (v0.1):

- find emails, phone numbers, SSNs, credit cards, IBANs, IP addresses, API keys, JWTs and private keys in one pass;
- replace them with stable pseudonyms (`alice@example.com` → `<EMAIL_ADDRESS_7F3A2C1B>`, the same every time for
  the same key), realistic fakes, masks or hashes;
- restore pseudonyms in an LLM's reply from an encrypted session vault;
- plug into FastAPI, Django and Django REST Framework, `logging`, Polars, pandas, LangChain and LlamaIndex;
- speak Presidio's result shapes, so switching is one import line.

## Use

```python
import redacto

r = redacto.redact(
    "Mail jane@example.com or call +1 212-555-0123",
    operators={"DEFAULT": {"type": "pseudonym"}},
    key="your secret key",  # same key, same pseudonyms, in every process
)
r.text  # 'Mail <EMAIL_ADDRESS_…> or call <PHONE_NUMBER_…>'
```

## Custom rules, dictionaries and allow-lists

Your own IDs, your own name lists, and values that must never be touched go in one config file
(YAML needs `pip install "redacto[yaml]"`; JSON needs nothing). `redacto.config_schema()` returns its
JSON Schema.

```yaml
version: 1
rules:
  - name: customer id
    entity: CUSTOMER_ID
    pattern: '\bCUST-\d{6}\b'     # Rust regex syntax: no look-around; write your own \b
dictionaries:
  - name: staff
    entity: PERSON
    terms: [Ada Lovelace, Grace Hopper]   # whole words only; or `path: staff.txt`
allow: [support@example.com]
operators:
  DEFAULT: {type: pseudonym}
```

```python
redactor = redacto.Redactor.from_config("redact-config.yaml", key=secret)
redactor.redact("CUST-123456 wrote to Ada Lovelace")
# Names from your own NER model get the same stable pseudonyms:
redactor.redact(text, extra_spans=[("PERSON", 0, 12, 0.9)])
```

A full example is in `examples/redact-config.yaml`. Mistakes (a bad regex, an unknown operator or
entity, a misspelt key) fail when the config loads, naming the rule.

## Install (development)

```sh
make check   # Rust fmt + clippy + tests, then ruff + mypy + pytest
```

Integrations are optional extras: `pip install "redacto[fastapi]"`, `[django]`, `[drf]`, `[polars]`, `[pandas]`,
`[langchain]`, `[llamaindex]`, `[yaml]`.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
