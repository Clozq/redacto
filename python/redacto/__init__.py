"""redacto: fast, deterministic PII and secrets redaction with a Rust core."""

from collections.abc import Iterable, Mapping
from typing import Any

from redacto import _core
from redacto._config import config_schema
from redacto._core import __version__, char_offset
from redacto._redactor import Redactor, Span
from redacto._session import NoKeyWarning, Session
from redacto.types import OperatorResult, RecognizerResult, RedactResult

#: Built-in entity types.
ENTITIES: tuple[str, ...] = tuple(_core.entities())

_default = Redactor()


def analyze(
    text: str,
    entities: Iterable[str] | None = None,
    score_threshold: float = 0.0,
    extra_spans: Iterable[Span] | None = None,
) -> list[RecognizerResult]:
    """Find PII and secrets in `text` with the built-in detectors.

    Returns non-overlapping results sorted by start, with character offsets. `entities` limits
    the search to those types (unknown names raise ValueError); results scoring under
    `score_threshold` are dropped. `extra_spans` (from your own NER, say: RecognizerResult-like
    objects, mappings or `(entity_type, start, end[, score])` tuples) compete with detected values
    under the same overlap rules.
    """
    return _default.analyze(text, entities, score_threshold, extra_spans)


def redact(
    text: str,
    *,
    operators: Mapping[str, Mapping[str, Any]] | None = None,
    key: bytes | str | None = None,
    session: Session | None = None,
    entities: Iterable[str] | None = None,
    score_threshold: float = 0.0,
    extra_spans: Iterable[Span] | None = None,
) -> RedactResult:
    """Find PII and secrets in `text` (plus `extra_spans`) and replace them.

    `operators` maps an entity type (or `"DEFAULT"`) to an operator such as
    `{"type": "pseudonym"}` or `{"type": "mask", "chars_to_mask": 4, "from_end": True}`.
    Without operators every value becomes `<ENTITY_TYPE>`. Pass a `session` to keep pseudonyms
    consistent and collision-free across calls, or a `key` for a one-off session. For custom
    rules, dictionaries and allow-lists use `Redactor.from_config`.
    """
    return _default._redact(
        text, operators, key, session, entities, score_threshold, extra_spans, stacklevel=4
    )


__all__ = [
    "ENTITIES",
    "NoKeyWarning",
    "OperatorResult",
    "RecognizerResult",
    "RedactResult",
    "Redactor",
    "Session",
    "__version__",
    "analyze",
    "char_offset",
    "config_schema",
    "redact",
]
