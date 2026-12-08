"""redacto: fast, deterministic PII and secrets redaction with a Rust core."""

from collections.abc import Iterable

from redacto import _core
from redacto._core import __version__, char_offset
from redacto.types import RecognizerResult

#: Built-in entity types.
ENTITIES: tuple[str, ...] = tuple(_core.entities())


def analyze(
    text: str, entities: Iterable[str] | None = None, score_threshold: float = 0.0
) -> list[RecognizerResult]:
    """Find PII and secrets in `text`.

    Returns non-overlapping results sorted by start, with character offsets. `entities` limits
    the search to those types (unknown names raise ValueError); results scoring under
    `score_threshold` are dropped.
    """
    if isinstance(entities, str):
        raise TypeError("entities must be a list of entity type names, not a single string")
    wanted = None if entities is None else list(entities)
    return [RecognizerResult(*r) for r in _core.analyze(text, wanted, score_threshold)]


__all__ = ["ENTITIES", "RecognizerResult", "__version__", "analyze", "char_offset"]
