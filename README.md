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

## Install (development)

```sh
make check   # Rust fmt + clippy + tests, then ruff + mypy + pytest
```

Integrations are optional extras: `pip install "redacto[fastapi]"`, `[django]`, `[drf]`, `[polars]`, `[pandas]`,
`[langchain]`, `[llamaindex]`.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
