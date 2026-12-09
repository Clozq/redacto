"""redacto: fast, deterministic PII and secrets redaction with a Rust core."""

from collections.abc import Iterable, Iterator, Mapping
from typing import Any

from redacto import _core
from redacto._config import config_schema
from redacto._core import __version__, char_offset
from redacto._redactor import Redactor, Span
from redacto._session import NoKeyWarning, Session, VaultError
from redacto._stream import Chunks, PathOrFile
from redacto._stream import open_stream as _open_stream
from redacto._stream import redact_file as _redact_file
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


def redact_batch(
    texts: Iterable[str],
    *,
    operators: Mapping[str, Mapping[str, Any]] | None = None,
    key: bytes | str | None = None,
    session: Session | None = None,
    entities: Iterable[str] | None = None,
    score_threshold: float = 0.0,
    extra_spans: Iterable[Iterable[Any] | None] | None = None,
    threads: int | None = None,
) -> list[RedactResult]:
    """`redact` over many texts in parallel, one session for the batch; see
    `Redactor.redact_batch`."""
    return _default._batch(
        texts, operators, key, session, entities, score_threshold, extra_spans, threads, 4
    )


def redact_stream(
    chunks: Chunks,
    *,
    operators: Mapping[str, Mapping[str, Any]] | None = None,
    key: bytes | str | None = None,
    session: Session | None = None,
    entities: Iterable[str] | None = None,
    score_threshold: float = 0.0,
    line_mode: bool = False,
    max_match: int | None = None,
) -> Iterator[Any]:
    """`redact` for text arriving in chunks (str or bytes iterables, file objects), in bounded
    memory and with the same output; see `Redactor.redact_stream`."""
    return _open_stream(
        _default,
        chunks,
        operators,
        key,
        session,
        entities,
        score_threshold,
        line_mode,
        max_match,
        stacklevel=3,
    )


def redact_file(
    src: PathOrFile,
    dst: PathOrFile,
    *,
    operators: Mapping[str, Mapping[str, Any]] | None = None,
    key: bytes | str | None = None,
    session: Session | None = None,
    entities: Iterable[str] | None = None,
    score_threshold: float = 0.0,
    line_mode: bool = False,
    max_match: int | None = None,
) -> int:
    """Redact a file into another (paths or file objects); returns the bytes written. See
    `Redactor.redact_file`."""
    options = {
        "operators": operators,
        "key": key,
        "session": session,
        "entities": entities,
        "score_threshold": score_threshold,
        "line_mode": line_mode,
        "max_match": max_match,
    }
    return _redact_file(_default, src, dst, options, stacklevel=3)


__all__ = [
    "ENTITIES",
    "NoKeyWarning",
    "OperatorResult",
    "RecognizerResult",
    "RedactResult",
    "Redactor",
    "Session",
    "VaultError",
    "__version__",
    "analyze",
    "char_offset",
    "config_schema",
    "redact",
    "redact_batch",
    "redact_file",
    "redact_stream",
]
