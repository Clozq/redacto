# redacto

Fast, deterministic PII and secrets redaction for Python, with a Rust core.

> Alpha: 0.1.0 is the first release, and the API may still change before 1.0.
> [Benchmark](BENCHMARK.md) · [Docs](docs/) · [Security policy](SECURITY.md)

What it does:

- find emails, phone numbers, SSNs, credit cards, IBANs, IP addresses, API keys, JWTs and private keys in one pass;
- replace them with stable pseudonyms (`alice@example.com` → `<EMAIL_ADDRESS_7F3A2C1B>`, the same every time for
  the same key), realistic fakes, masks or hashes;
- restore pseudonyms in an LLM's reply from an encrypted session vault;
- plug into FastAPI, Django and Django REST Framework, `logging`, Polars, pandas, LangChain and LlamaIndex;
- speak Presidio's result shapes, so switching is one import line.

## Use

```sh
pip install redacto
```

```python
import os
import re

import redacto

r = redacto.redact(
    "Mail jane@example.com or call +1 212-555-0123",
    operators={"DEFAULT": {"type": "pseudonym"}},
    key=os.environ["REDACTO_KEY"],  # same key, same pseudonyms, in every process
)
assert re.fullmatch(r"Mail <EMAIL_ADDRESS_[0-9A-F]{8}> or call <PHONE_NUMBER_[0-9A-F]{8}>", r.text)
```

## Custom rules, dictionaries and allow-lists

Your own IDs, your own name lists, and values that must never be touched go in one config file
(YAML needs `pip install "redacto[yaml]"`; JSON needs nothing). `redacto.config_schema()` returns its
JSON Schema.

```yaml redact-config.yaml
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
import os

import redacto

redactor = redacto.Redactor.from_config("redact-config.yaml", key=os.environ["REDACTO_KEY"])
text = redactor.redact("CUST-123456 wrote to Ada Lovelace").text
assert re.fullmatch(r"<CUSTOMER_ID_[0-9A-F]{8}> wrote to <PERSON_[0-9A-F]{8}>", text)
# Names from your own NER model get the same stable pseudonyms:
redactor.redact("Ada Quill replied", extra_spans=[("PERSON", 0, 9, 0.9)])
```

A full example is in `examples/redact-config.yaml`. Mistakes (a bad regex, an unknown operator or
entity, a misspelt key) fail when the config loads, naming the rule.

## Streams and large files

```python
import redacto

redacto.redact_file("app.log", "app.redacted.log")  # 1 MiB at a time, GIL released
with open("app.log", "rb") as chunks, open("app.clean.log", "wb") as sink:
    for piece in redacto.redact_stream(chunks):  # str or bytes chunks, or a file object
        sink.write(piece)
```

The output is exactly what `redact` gives for the whole input, while only a bounded tail is held
(the longest match any detector can report: 16 KiB for built-ins such as private key blocks, more
for long custom rules or dictionary terms; a longer match is held until it ends, and only chains of
matches running past 1 MiB may be cut). A 1 GiB log
streams with under 64 MiB of extra memory. `line_mode=True` cuts after newlines with no tail: faster
for logs, but a value spanning lines (a private key block) can be missed at a batch boundary.

## Restore and the vault

A session remembers each pseudonym token it emitted, so an LLM's reply can be turned back into the
user's words. The model only ever sees tokens:

```python
import redacto

session = redacto.Session(key="FAKE-key-from-your-secret-store")
prompt = redacto.redact(
    "Email jane@example.com about it", operators={"DEFAULT": {"type": "pseudonym"}}, session=session
).text
reply = f"Done: I wrote to {prompt.split()[1]}."  # what the model sends back
assert session.restore(reply) == "Done: I wrote to jane@example.com."
```

`session.restore_stream(chunks)` does the same for a streamed reply, with tokens split across chunks
at any position. Tokens the session never emitted stay as they are. Variants of one value
(`Jane@Example.com`, `jane@example.com`) share a token and restore to the first spelling seen.

The vault lives in memory. To keep a conversation across processes, `session.export_vault(key)`
gives one encrypted blob (XChaCha20-Poly1305, a fresh random nonce each time, a key of at least 16
bytes: use a dedicated high-entropy secret, not a password and not the pseudonym key). Store it where you like, for example Redis with
an expiry, and `session.import_vault(blob, key)` it back. A wrong key or damaged blob raises
`redacto.VaultError` and adds nothing. `session.forget()` wipes the vault now;
`Session(..., ttl=3600)` wipes it an hour after its first entry (checked when the session is next
used).

## Batches, dataframes and AI frameworks

`redact_batch(texts)` redacts many texts at once: detection runs in parallel (up to 8 threads, GIL
released) and one session covers the batch, so the results equal a loop over `redact` with that
session. On 100k short strings it is at least 3x faster than the loop on 4 threads (the batch
benchmark fails below that).

```python
results = redacto.redact_batch(["mail jane@example.com", "card 4111 1111 1111 1111"])
```

| Extra | Helper |
|---|---|
| `redacto[polars]` | `integrations.polars.redact_series(s)`, `redact_expr("col")` for `with_columns` (nulls, name and length kept) |
| `redacto[pandas]` | `integrations.pandas.redact_series(s)` (index, name and missing values kept) |
| `redacto[langchain]` | `RedactingTransformer` for documents; `reversible()` gives `.redact` and `.restore` runnables for `pair.redact \| prompt \| llm \| StrOutputParser() \| pair.restore` |
| `redacto[llamaindex]` | `RedactingPostprocessor` for `node_postprocessors=[...]` |
| none | `integrations.ner.spacy_spans(doc)` and `gliner_spans(predictions)` turn your own NER output into `extra_spans` |

redacto ships no NER model: names and addresses come from your dictionaries or from the model you
already run, through the adapters above.

## FastAPI and Starlette

```python
from typing import Annotated

from fastapi import Depends, FastAPI
from redacto import Session
from redacto.integrations.fastapi import RedactoMiddleware, Rule, redacto_session

app = FastAPI()
app.add_middleware(
    RedactoMiddleware,
    rules=[Rule("/v1/chat/*", methods=["POST"], response=False, fields=["messages.*.content"])],
    operators={"DEFAULT": {"type": "pseudonym"}},
    key_env="REDACTO_KEY",  # the key lives in the environment, never in code
)


@app.post("/v1/chat/completions")
async def chat(body: dict, session: Annotated[Session, Depends(redacto_session)]) -> dict:
    return {"prompt_the_model_sees": body["messages"][-1]["content"]}
```

Requests and responses (JSON field-aware, or text) are redacted on matching routes; streamed text,
NDJSON and server-sent events go one line (event) at a time without holding the whole body, so a
value split across LLM token events is not caught: proxy model replies with `response=False` and
restore them. Requests that share an
unguessable `X-Conversation-Id` share a session, so a chat keeps stable pseudonyms. Bodies over
`max_body` (10 MiB) are refused with 413, never passed on unredacted. `@redact_response` redacts a
single route's return value. A runnable proxy is in `examples/fastapi_llm_proxy/`.

## Django and Django REST Framework

```python
INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "rest_framework",
    "redacto.integrations.django",
]
MIDDLEWARE = ["redacto.integrations.django.RedactoMiddleware"]
REDACTO = {
    "OPERATORS": {"DEFAULT": {"type": "pseudonym"}},
    "KEY_ENV": "REDACTO_KEY",
    "RULES": [{"path": "/api/support/*", "methods": ["POST"], "response": False}],
    "UNMASK_PERMISSION": "rest_framework.permissions.IsAdminUser",
}
```

DRF serializers redact chosen fields in output with `RedactingSerializerMixin` and
`Meta.redact_fields`; see [Django](docs/integrations/django.md) and [DRF](docs/integrations/drf.md).

Also `RedactedCharField`, `RedactedEmailField`, `RedactingJSONRenderer` (every string in a
response) and a `LOGGING` filter (`redacto.integrations.django.RedactingFilter`). `manage.py check`
reports a missing key or a bad config. A runnable project is in `examples/drf_project/`.

## Command line

The package installs a `redacto` command (also `python -m redacto`):

```sh
redacto analyze app.log                         # one JSON line per finding (values hidden)
cat app.log | redacto redact --config rules.yaml > clean.log   # streamed, constant memory
redacto redact --pseudonym --key-env REDACTO_KEY \
    --vault run.vault --vault-key-env REDACTO_VAULT_KEY chat.txt > safe.txt
redacto restore --vault run.vault --vault-key-env REDACTO_VAULT_KEY reply.txt
```

Keys come from the environment variables you name, never from arguments, so they stay out of
shell history. `redact --vault` writes the encrypted vault when the run ends (also when it stops
early, so every pseudonym written stays restorable), adding to an existing one; `restore` reads
it. The vault file is owner-only on Linux and macOS; on Windows it takes its folder's
permissions. Redaction streams in constant memory, except that pseudonyms keep one entry per
distinct value for the run. `analyze --show-values` adds each value to its line.
Exit codes: 0 ok, 1 input or output error, 2 bad usage or bad config, 3 bad key (variable unset,
vault key under 16 bytes, wrong vault key or damaged vault).

## Benchmarks

`make bench-compare` generates a seeded synthetic corpus (20,000 logs, chat lines, CSV rows and
code snippets; every value from a test or reserved range), scores redacto, Presidio (pattern
recognizers, no NER model) and scrubadub per entity, and writes every number to
[bench/results/latest.json](bench/results/latest.json) with the machine and tool versions.
`make bench` reruns redacto alone and fails if accuracy or speed drop below the committed results.

On an Apple M3 Ultra, one call per document, each tool limited to the entities they share:
redacto 34 MB/s, Presidio 0.12 MB/s, scrubadub 0.81 MB/s (redacto with all 10 entity types:
36 MB/s). Overlap F1 on the entities all three share, leaving out values from reserved ranges
that libphonenumber and python-stdnum reject by design (UK drama numbers, the SSN advertising
range):

| Entity | redacto | Presidio | scrubadub |
|---|---|---|---|
| EMAIL_ADDRESS | 1.00 | 0.97 | 0.94 |
| PHONE_NUMBER | 1.00 | 0.82 | 0.95 |
| CREDIT_CARD | 1.00 | 1.00 | 0.14 |

scrubadub finds a card only when whitespace surrounds it, which most of this corpus's cards are
not. The corpus uses formats redacto's detectors target, so its scores show coverage of those formats,
not real-world recall; the results file lists this and the other caveats.

## Documentation

- Integrations: [FastAPI](docs/integrations/fastapi.md), [Django](docs/integrations/django.md),
  [DRF](docs/integrations/drf.md), [logging](docs/integrations/logging.md),
  [Polars](docs/integrations/polars.md), [pandas](docs/integrations/pandas.md),
  [LangChain](docs/integrations/langchain.md), [LlamaIndex](docs/integrations/llamaindex.md)
- [What redacto detects and what it misses](docs/detection.md)
- [Moving from Presidio](docs/presidio-migration.md)
- [Security notes](docs/security.md): keys, rotation, the vault, pseudonym guessing
- [Benchmark](BENCHMARK.md): every number, with its machine, versions and caveats

## Install (development)

```sh
make check   # Rust fmt + clippy + tests, then ruff + mypy + pytest
```

Integrations are optional extras: `pip install "redacto[fastapi]"`, `[django]`, `[drf]`, `[polars]`, `[pandas]`,
`[langchain]`, `[llamaindex]`, `[yaml]`.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
