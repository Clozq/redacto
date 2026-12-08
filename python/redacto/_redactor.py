"""`Redactor`: one config (rules, dictionaries, allow-list, operators, token style) plus a key."""

import json
import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from redacto import _core
from redacto._config import load_file, prepare
from redacto._session import Session, _key_bytes
from redacto.types import OperatorResult, RecognizerResult, RedactResult

_KEYED_OPERATORS = {"hash", "pseudonym", "synthetic"}

#: A caller span: a RecognizerResult-like object, a mapping with the same keys, or a tuple
#: `(entity_type, start, end[, score])`. Offsets are characters; score defaults to 1.0.
Span = Any


def _entity_list(entities: Iterable[str] | None) -> list[str] | None:
    if isinstance(entities, str):
        raise TypeError("entities must be a list of entity type names, not a single string")
    return None if entities is None else list(entities)


def _is_index(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def _span(i: int, span: Span) -> tuple[str, int, int, float]:
    fields: tuple[Any, ...]
    if isinstance(span, Mapping):
        fields = (span.get("entity_type"), span.get("start"), span.get("end"), span.get("score"))
    elif isinstance(span, tuple | list):
        fields = (*span, None) if len(span) == 3 else tuple(span)
    else:
        fields = tuple(getattr(span, f, None) for f in ("entity_type", "start", "end", "score"))
    if len(fields) != 4:
        raise ValueError(f"extra_spans[{i}]: expected (entity_type, start, end[, score])")
    entity, start, end, score = fields
    numeric = isinstance(score, int | float) and not isinstance(score, bool)
    if not isinstance(entity, str) or not _is_index(start) or not _is_index(end):
        raise ValueError(
            f"extra_spans[{i}]: need entity_type (text) and non-negative character offsets"
        )
    if score is not None and not numeric:
        raise ValueError(f"extra_spans[{i}]: score must be a number")
    return (entity, start, end, 1.0 if score is None else float(score))


def _spans(extra_spans: Iterable[Span] | None) -> list[tuple[str, int, int, float]] | None:
    if extra_spans is None:
        return None
    return [_span(i, s) for i, s in enumerate(extra_spans)]


class Redactor:
    """Detects and redacts with one config. Immutable and safe to share across threads.

    `config`: a mapping in the config schema (see `config_schema()`), or None for the built-in
    detectors. `key`: secret bytes or text that makes pseudonyms stable across processes; it is
    never part of a config file and never shown. Dictionary `path`s are read relative to
    `base_dir` (default: the current directory; `from_config` uses the file's folder).
    """

    __slots__ = ("_engine", "_key", "detected_entities", "entities")

    def __init__(
        self,
        config: Mapping[str, Any] | None = None,
        *,
        key: bytes | str | None = None,
        base_dir: str | os.PathLike[str] | None = None,
    ) -> None:
        if config is None:
            self._engine = _core.Engine()
        else:
            prepared = prepare(config, Path(base_dir) if base_dir is not None else Path.cwd())
            self._engine = _core.Engine(json.dumps(prepared))
        self._key = None if key is None else _key_bytes(key)
        #: Entity types this redactor knows: detected ones, then those only caller spans carry.
        self.entities: tuple[str, ...] = tuple(self._engine.entities())
        #: Entity types the detectors, rules and dictionaries find (caller spans aside).
        self.detected_entities: tuple[str, ...] = tuple(self._engine.detected_entities())

    @classmethod
    def from_config(
        cls,
        source: str | os.PathLike[str] | Mapping[str, Any],
        *,
        key: bytes | str | None = None,
    ) -> "Redactor":
        """Build from a `.yaml`/`.yml` (needs `redacto[yaml]`) or `.json` file, or a mapping.
        Every mistake raises ValueError naming the rule or dictionary at fault."""
        if isinstance(source, Mapping):
            return cls(source, key=key)
        path = Path(source)
        return cls(load_file(path), key=key, base_dir=path.parent)

    def __repr__(self) -> str:
        return f"Redactor({len(self.entities)} entity types)"

    def session(self) -> Session:
        """A new session with this redactor's key and token style (to share across calls)."""
        token_format, hash_length = self._engine.token_style()
        return Session(self._key, hash_length=hash_length, token_format=token_format)

    def analyze(
        self,
        text: str,
        entities: Iterable[str] | None = None,
        score_threshold: float = 0.0,
        extra_spans: Iterable[Span] | None = None,
    ) -> list[RecognizerResult]:
        """Non-overlapping results sorted by start, character offsets. `extra_spans` (from your
        own NER, say) compete with detected values under the same rules and allow-list."""
        found = self._engine.analyze(
            text, _entity_list(entities), score_threshold, _spans(extra_spans)
        )
        return [RecognizerResult(*r) for r in found]

    def redact(
        self,
        text: str,
        *,
        operators: Mapping[str, Mapping[str, Any]] | None = None,
        key: bytes | str | None = None,
        session: Session | None = None,
        entities: Iterable[str] | None = None,
        score_threshold: float = 0.0,
        extra_spans: Iterable[Span] | None = None,
    ) -> RedactResult:
        """Find values (plus `extra_spans`) and replace them. `operators` is laid over the
        config's per entity. Pass a `session` to keep surrogates consistent across calls, or a
        `key` to override this redactor's key for one call."""
        return self._redact(
            text, operators, key, session, entities, score_threshold, extra_spans, stacklevel=4
        )

    def _has_key(self) -> bool:
        return self._key is not None

    def _needs_key(self, operators: Mapping[str, Mapping[str, Any]] | None) -> bool:
        """Do the config's or these operators include hash, pseudonym or synthetic?"""
        if self._engine.operators_need_key():
            return True
        types = {dict(v).get("type") for v in (operators or {}).values()}
        return bool(types & _KEYED_OPERATORS)

    def _redact(
        self,
        text: str,
        operators: Mapping[str, Mapping[str, Any]] | None,
        key: bytes | str | None,
        session: Session | None,
        entities: Iterable[str] | None,
        score_threshold: float,
        extra_spans: Iterable[Span] | None,
        stacklevel: int,
    ) -> RedactResult:
        if session is None:
            token_format, hash_length = self._engine.token_style()
            session = Session(
                key if key is not None else self._key,
                hash_length=hash_length,
                token_format=token_format,
            )
        elif key is not None:
            raise ValueError("pass either key or session, not both (the session already has a key)")
        ops_json = None
        if operators is not None:
            ops_json = json.dumps({k: dict(v) for k, v in operators.items()})
        if self._needs_key(operators):
            session._warn_if_unkeyed(stacklevel=stacklevel)
        new_text, items = self._engine.redact(
            text,
            session._native,
            ops_json,
            _entity_list(entities),
            score_threshold,
            _spans(extra_spans),
        )
        return RedactResult(new_text, [OperatorResult(*i) for i in items])
