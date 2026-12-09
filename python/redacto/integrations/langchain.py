"""LangChain integration. Needs `pip install 'redacto[langchain]'`.

Documents::

    from redacto.integrations.langchain import RedactingTransformer

    clean_docs = RedactingTransformer().transform_documents(docs)

Chains that must not send personal data to the model, but show it back to the user::

    from redacto.integrations.langchain import reversible

    pair = reversible(key=secret)            # pseudonyms, one session for the conversation
    chain = prompt | pair.redact | llm | StrOutputParser() | pair.restore
    # or redact one template variable: {"question": pair.redact} | prompt | llm | ...

`redact` takes text, messages, lists of messages or prompt values and returns the same shape;
in messages it covers the content and tool-call arguments. `restore` does the same in reverse,
also on streamed text (tokens split across chunks are restored); messages are restored whole, so
put a string output parser before it when streaming.
"""

import copy
import itertools
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from redacto._optional import require
from redacto._redactor import Redactor
from redacto._session import Session
from redacto._stream import _utf8

langchain_core = require("langchain_core", "langchain")

from langchain_core.documents import BaseDocumentTransformer, Document  # noqa: E402
from langchain_core.messages import BaseMessage  # noqa: E402
from langchain_core.prompt_values import (  # noqa: E402
    ChatPromptValue,
    PromptValue,
    StringPromptValue,
)
from langchain_core.runnables import RunnableGenerator, RunnableLambda  # noqa: E402

PSEUDONYMS: Mapping[str, Mapping[str, Any]] = {"DEFAULT": {"type": "pseudonym"}}


class RedactingTransformer(BaseDocumentTransformer):
    """Returns new documents with `page_content` redacted; metadata (copied) and ids kept.
    `options` are `Redactor.redact_batch`'s (operators, key, session, entities, ...)."""

    def __init__(self, redactor: Redactor | None = None, **options: Any) -> None:
        self._redactor = redactor if redactor is not None else Redactor()
        self._options = options

    def transform_documents(self, documents: Sequence[Document], **kwargs: Any) -> list[Document]:
        docs = list(documents)
        results = self._redactor.redact_batch([d.page_content for d in docs], **self._options)
        return [
            Document(page_content=r.text, metadata=_copy(d.metadata), id=d.id)
            for d, r in zip(docs, results, strict=True)
        ]

    async def atransform_documents(
        self, documents: Sequence[Document], **kwargs: Any
    ) -> list[Document]:
        return self.transform_documents(documents, **kwargs)


@dataclass(frozen=True)
class Reversible:
    """A redact runnable and a restore runnable sharing one session."""

    redact: Any
    restore: Any
    session: Session


def reversible(
    session: Session | None = None,
    *,
    redactor: Redactor | None = None,
    operators: Mapping[str, Mapping[str, Any]] | None = None,
    key: bytes | str | None = None,
    entities: Sequence[str] | None = None,
    score_threshold: float = 0.0,
) -> Reversible:
    """A redact/restore pair for a chain. Pseudonyms by default; one session (a new one unless
    given, keyed with `key` or the redactor's key) for both, so restore knows every token."""
    redactor = redactor if redactor is not None else Redactor()
    if session is None:
        session = redactor._session(key)
    elif key is not None:
        raise ValueError("pass either key or session, not both (the session already has a key)")
    ops = PSEUDONYMS if operators is None else operators
    chosen = session

    def scrub(text: str) -> str:
        return redactor.redact(
            text,
            operators=ops,
            session=chosen,
            entities=entities,
            score_threshold=score_threshold,
        ).text

    def redact(value: Any) -> Any:
        return _map_text(value, scrub)

    def restore_one(value: Any) -> Any:
        return _map_text(value, chosen.restore)

    def restore(chunks: Iterator[Any]) -> Iterator[Any]:
        it = iter(chunks)
        first = next(it, _END)
        if first is _END:
            return
        if isinstance(first, str):
            yield from chosen.restore_stream(itertools.chain([first], it))
            return
        yield restore_one(first)
        for chunk in it:
            yield restore_one(chunk)

    async def arestore(chunks: AsyncIterator[Any]) -> AsyncIterator[Any]:
        stream = None
        async for chunk in chunks:
            if isinstance(chunk, str):
                if stream is None:
                    stream = chosen._native.restore_stream()
                out = stream.feed(_utf8(chunk))
                if out:
                    yield out.decode("utf-8")
            else:
                yield restore_one(chunk)
        if stream is not None:
            rest = stream.finish()
            if rest:
                yield rest.decode("utf-8")

    return Reversible(
        redact=RunnableLambda(redact, name="redacto_redact"),
        restore=RunnableGenerator(restore, arestore, name="redacto_restore"),
        session=session,
    )


_END = object()


def _map_text(value: Any, fn: Any) -> Any:
    """`value` with `fn` applied to its text: str, messages (str or text-block content), lists
    and tuples of these, and prompt values."""
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, BaseMessage):
        update: dict[str, Any] = {"content": _content(value.content, fn)}
        calls = getattr(value, "tool_calls", None)
        if calls:
            update["tool_calls"] = [{**c, "args": _strings(c.get("args"), fn)} for c in calls]
        invalid = getattr(value, "invalid_tool_calls", None)
        if invalid:
            update["invalid_tool_calls"] = [
                {**c, "args": _strings(c.get("args"), fn)} for c in invalid
            ]
        extra = value.additional_kwargs
        if any(k in extra for k in ("tool_calls", "function_call")):
            update["additional_kwargs"] = {
                k: _strings(v, fn) if k in ("tool_calls", "function_call") else v
                for k, v in extra.items()
            }
        return value.model_copy(update=update)
    if isinstance(value, StringPromptValue):
        return StringPromptValue(text=fn(value.text))
    if isinstance(value, PromptValue):
        return ChatPromptValue(messages=[_map_text(m, fn) for m in value.to_messages()])
    if isinstance(value, list | tuple):
        return type(value)(_map_text(v, fn) for v in value)
    raise TypeError(
        f"redacto can redact text, messages and prompt values, not {type(value).__name__}"
    )


def _content(content: Any, fn: Any) -> Any:
    if isinstance(content, str):
        return fn(content)
    out = []
    for block in content:
        if isinstance(block, str):
            out.append(fn(block))
        elif isinstance(block, dict) and block.get("type") == "text":
            out.append({**block, "text": fn(block.get("text", ""))})
        else:
            out.append(block)
    return out


def _strings(value: Any, fn: Any) -> Any:
    """`value` with `fn` applied to every string inside it (tool-call arguments: dicts, lists,
    or a JSON string, whose quoted values the detectors find as they would in any text)."""
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, Mapping):
        return {k: _strings(v, fn) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return type(value)(_strings(v, fn) for v in value)
    return value


def _copy(metadata: Any) -> Any:
    """A deep copy of document metadata (a shallow one when something in it cannot be copied)."""
    try:
        return copy.deepcopy(metadata)
    except Exception:
        return dict(metadata)
