"""F10 T3: the LangChain transformer and the reversible redact/restore pair (synthetic values)."""

import asyncio
import json
from collections.abc import AsyncIterator

import pytest

pytest.importorskip("langchain_core")

from langchain_core.documents import Document  # noqa: E402
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage  # noqa: E402
from langchain_core.prompt_values import ChatPromptValue, StringPromptValue  # noqa: E402
from langchain_core.runnables import RunnableLambda  # noqa: E402
from redacto.integrations.langchain import RedactingTransformer, reversible  # noqa: E402

KEY = "FAKE-langchain-key"
EMAIL = "jane@example.com"


def test_transformer_redacts_content_and_copies_metadata() -> None:
    meta: dict[str, object] = {"source": "ticket-1", "tags": ["a"]}
    docs = [Document(page_content=f"mail {EMAIL}", metadata=meta, id="d1"), Document("plain")]
    out = RedactingTransformer().transform_documents(docs)
    assert [d.page_content for d in out] == ["mail <EMAIL_ADDRESS>", "plain"]
    assert out[0].metadata == meta and out[0].metadata is not meta and out[0].id == "d1"
    assert out[0].metadata["tags"] is not meta["tags"]  # nested values are not shared
    assert docs[0].page_content == f"mail {EMAIL}"
    again = asyncio.run(RedactingTransformer().atransform_documents(docs))
    assert [d.page_content for d in again] == [d.page_content for d in out]


def test_reversible_pair_round_trips_through_a_chain() -> None:
    pair = reversible(key=KEY)
    seen: list[str] = []

    def fake_llm(prompt: ChatPromptValue) -> str:
        text = prompt.to_messages()[-1].content
        assert isinstance(text, str)
        seen.append(text)
        return f"Sure, I will write to {text.split()[-1]}"

    chain = pair.redact | RunnableLambda(fake_llm) | pair.restore
    prompt = ChatPromptValue(messages=[SystemMessage("be brief"), HumanMessage(f"mail {EMAIL}")])
    assert chain.invoke(prompt) == f"Sure, I will write to {EMAIL}"
    assert EMAIL not in seen[0] and "<EMAIL_ADDRESS_" in seen[0]
    # Shapes are kept.
    assert pair.redact.invoke(f"to {EMAIL}") == seen[0].replace("mail", "to")
    msgs = pair.redact.invoke([HumanMessage(f"to {EMAIL}"), AIMessage("ok")])
    assert isinstance(msgs[0], HumanMessage) and EMAIL not in msgs[0].content
    assert isinstance(pair.redact.invoke(StringPromptValue(text=EMAIL)), StringPromptValue)
    block = pair.redact.invoke(HumanMessage(content=[{"type": "text", "text": EMAIL}]))
    assert EMAIL not in str(block.content)
    restored = pair.restore.invoke(AIMessage(content=msgs[0].content))
    assert isinstance(restored, AIMessage) and restored.content == f"to {EMAIL}"
    with pytest.raises(TypeError, match="not int"):
        pair.redact.invoke(3)


def test_restore_streams_tokens_split_across_chunks() -> None:
    pair = reversible(key=KEY)
    token = pair.redact.invoke(EMAIL)
    reply = f"Write to {token} or {token}."
    for size in (1, 3, 7):
        chunks = [reply[i : i + size] for i in range(0, len(reply), size)]
        assert "".join(pair.restore.transform(iter(chunks))) == f"Write to {EMAIL} or {EMAIL}."

        async def collect(parts: list[str] = chunks) -> str:
            async def gen() -> AsyncIterator[str]:
                for p in parts:
                    yield p

            return "".join([c async for c in pair.restore.atransform(gen())])

        assert asyncio.run(collect()) == f"Write to {EMAIL} or {EMAIL}."
    with pytest.raises(ValueError, match="either key or session"):
        reversible(pair.session, key=KEY)


def test_tool_call_arguments_are_redacted_and_restored() -> None:
    pair = reversible(key=KEY)
    call = {"name": "send_mail", "args": {"to": EMAIL, "cc": [EMAIL]}, "id": "c1"}
    msg = AIMessage(content="", tool_calls=[call])
    red = pair.redact.invoke([HumanMessage(f"mail {EMAIL}"), msg])[1]
    args = red.tool_calls[0]["args"]
    assert EMAIL not in str(args) and args["to"].startswith("<EMAIL_ADDRESS_")
    assert red.tool_calls[0]["name"] == "send_mail" and red.tool_calls[0]["id"] == "c1"
    back = pair.restore.invoke(AIMessage(content="", tool_calls=[{**call, "args": args}]))
    assert back.tool_calls[0]["args"] == {"to": EMAIL, "cc": [EMAIL]}
    raw = AIMessage(
        content="",
        additional_kwargs={"function_call": {"name": "f", "arguments": json.dumps({"to": EMAIL})}},
    )
    hidden = pair.redact.invoke(raw)
    assert EMAIL not in str(hidden.additional_kwargs)
    assert pair.restore.invoke(hidden).additional_kwargs == raw.additional_kwargs
