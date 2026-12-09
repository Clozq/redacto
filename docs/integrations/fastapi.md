# FastAPI and Starlette

Redact request and response bodies, and keep one session per conversation so a value gets the
same pseudonym on every turn.

```sh
pip install 'redacto[fastapi]'
```

```python
from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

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
    prompt = body["messages"][-1]["content"]  # already redacted: safe to send to a model
    reply = f"Sure, I will write to {prompt.split()[-1]}"  # what a model might answer
    return {"prompt": prompt, "reply": session.restore(reply)}  # back in the user's words


client = TestClient(app)
answer = client.post(
    "/v1/chat/completions",
    json={"messages": [{"role": "user", "content": "Please email jane@example.com"}]},
    headers={"X-Conversation-Id": "5f0c6a8e-1d2b-4c3a-9e7f-0a1b2c3d4e5f"},
).json()
assert "jane@example.com" not in answer["prompt"]
assert answer["reply"] == "Sure, I will write to jane@example.com"
```

## Options

- `rules`: which routes, methods and directions (`request`, `response`) to redact, and which
  JSON `fields` (dotted paths, `*` for any key or item). Default: every route, both directions,
  every string value.
- `operators`, `redactor`: how values are replaced (default `<ENTITY_TYPE>`); a `Rule` can carry
  its own operators.
- `key_env`: the environment variable holding the pseudonym key.
- `exclude`: path globs never touched; `max_body`: larger bodies are refused (default 10 MiB).
- `conversation_header`: requests with the same value share a session (default
  `X-Conversation-Id`). Use random UUIDs: anyone who can send a known id joins that session.
- `sessions`: a `SessionStore(max_sessions=10_000, ttl=3600, max_vault=100_000,
  max_total=1_000_000)`. A conversation whose vault passes `max_vault` surrogates starts afresh;
  past `max_total` in all, the least recently used vaults are wiped. Their tokens then stay
  unrestored, but a client cannot grow memory without bound.

## Limits

- Request bodies are read as the application will read them: JSON from its bytes (UTF-8/16/32,
  escapes decoded), text in its declared charset. Invalid JSON is refused with 400, and a charset
  that does not keep ASCII as ASCII (UTF-16 text, EBCDIC) or does not match the body with 415.
  Forms, multipart uploads, XML and WebSocket messages are not redacted.
- Put compression (`GZipMiddleware`) outside this middleware; compressed responses are left
  alone (compressed requests are refused with 415).
- Streamed text, NDJSON and server-sent events are redacted one line (one event) at a time. A
  value split across network chunks inside a line is found; a value split across lines or
  events is not. LLM token streams send a few characters per event, so for a model's streamed
  reply use `response=False` and `session.restore` (as in the example above), or redact the
  assembled text, or call the model without streaming.
