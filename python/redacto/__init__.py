"""redacto: fast, deterministic PII and secrets redaction with a Rust core."""

import json
from collections.abc import Iterable, Mapping
from typing import Any

from redacto import _core
from redacto._core import __version__, char_offset
from redacto._session import NoKeyWarning, Session
from redacto.types import OperatorResult, RecognizerResult, RedactResult

#: Built-in entity types.
ENTITIES: tuple[str, ...] = tuple(_core.entities())

_KEYED_OPERATORS = {"hash", "pseudonym", "synthetic"}


def _entity_list(entities: Iterable[str] | None) -> list[str] | None:
    if isinstance(entities, str):
        raise TypeError("entities must be a list of entity type names, not a single string")
    return None if entities is None else list(entities)


def analyze(
    text: str, entities: Iterable[str] | None = None, score_threshold: float = 0.0
) -> list[RecognizerResult]:
    """Find PII and secrets in `text`.

    Returns non-overlapping results sorted by start, with character offsets. `entities` limits
    the search to those types (unknown names raise ValueError); results scoring under
    `score_threshold` are dropped.
    """
    found = _core.analyze(text, _entity_list(entities), score_threshold)
    return [RecognizerResult(*r) for r in found]


def redact(
    text: str,
    *,
    operators: Mapping[str, Mapping[str, Any]] | None = None,
    key: bytes | str | None = None,
    session: Session | None = None,
    entities: Iterable[str] | None = None,
    score_threshold: float = 0.0,
) -> RedactResult:
    """Find PII and secrets in `text` and replace them.

    `operators` maps an entity type (or `"DEFAULT"`) to an operator such as
    `{"type": "pseudonym"}` or `{"type": "mask", "chars_to_mask": 4, "from_end": True}`.
    Without operators every value becomes `<ENTITY_TYPE>`. Pass a `session` to keep pseudonyms
    consistent and collision-free across calls, or a `key` for a one-off session.
    """
    if session is None:
        session = Session(key)
    elif key is not None:
        raise ValueError("pass either key or session, not both (the session already has a key)")
    ops_json = None
    if operators is not None:
        ops_json = json.dumps({k: dict(v) for k, v in operators.items()})
        if any(dict(v).get("type") in _KEYED_OPERATORS for v in operators.values()):
            session._warn_if_unkeyed()
    new_text, items = _core.redact(
        text, session._native, ops_json, _entity_list(entities), score_threshold
    )
    return RedactResult(new_text, [OperatorResult(*i) for i in items])


__all__ = [
    "ENTITIES",
    "NoKeyWarning",
    "OperatorResult",
    "RecognizerResult",
    "RedactResult",
    "Session",
    "__version__",
    "analyze",
    "char_offset",
    "redact",
]
