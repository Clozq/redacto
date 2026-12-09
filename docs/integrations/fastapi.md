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

## Limits

- Put compression (`GZipMiddleware`) outside this middleware; compressed bodies are left alone.
- Streamed text, NDJSON and server-sent events are redacted line by line: a value split across
  chunks is found, a value spanning a line break (a private key block) is not.
