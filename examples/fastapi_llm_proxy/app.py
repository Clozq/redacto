"""An LLM proxy that never sends personal data to the model.

Prompts are pseudonymized on the way in (only the message text), so the model sees stable tokens
such as <EMAIL_ADDRESS_3f9a1c2b> instead of the address, and the same address gets the same token
on every turn of a conversation (send an unguessable X-Conversation-Id).

Run it (needs `pip install 'redacto[fastapi]' uvicorn`)::

    export REDACTO_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
    uvicorn app:app --app-dir examples/fastapi_llm_proxy

Turning the tokens in the model's answer back into the real values needs the vault (F09); until
then the answer comes back with its tokens.
"""

import os
from typing import Annotated, Any

from fastapi import Depends, FastAPI
from redacto import Session
from redacto.integrations.fastapi import RedactoMiddleware, Rule, redacto_session

app = FastAPI(title="redacto LLM proxy example")
app.add_middleware(
    RedactoMiddleware,
    rules=[
        Rule(
            "/v1/chat/completions",
            methods=["POST"],
            fields=["messages.*.content"],
            response=False,  # the model's answer holds tokens, not personal data
        )
    ],
    operators={"DEFAULT": {"type": "pseudonym"}},
    key_env="REDACTO_KEY" if os.environ.get("REDACTO_KEY") else None,
)


def fake_llm(messages: list[dict[str, Any]]) -> str:
    """Stands in for the model call: it only ever sees pseudonymized text."""
    last = messages[-1]["content"] if messages else ""
    return f"You said: {last}"


@app.post("/v1/chat/completions")
async def chat(
    body: dict[str, Any], session: Annotated[Session, Depends(redacto_session)]
) -> dict[str, Any]:
    answer = fake_llm(body.get("messages", []))
    # F09: answer = session.restore(answer) puts the real values back for the caller.
    return {
        "choices": [{"message": {"role": "assistant", "content": answer}}],
        "redacto": {"surrogates_in_conversation": len(session)},
    }
