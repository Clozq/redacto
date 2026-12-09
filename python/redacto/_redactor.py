"""`Redactor`: one config (rules, dictionaries, allow-list, operators, token style) plus a key."""

import json
import os
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from redacto import _core
from redacto._config import load_file, prepare
from redacto._session import Session, _key_bytes
from redacto.types import OperatorResult, RecognizerResult, RedactResult

if TYPE_CHECKING:
    from redacto._stream import Chunks, PathOrFile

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
        return self._session(None)

    def _session(self, key: bytes | str | None) -> Session:
        token_format, hash_length = self._engine.token_style()
        return Session(
            key if key is not None else self._key,
            hash_length=hash_length,
            token_format=token_format,
        )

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

    def redact_batch(
        self,
        texts: Iterable[str],
        *,
        operators: Mapping[str, Mapping[str, Any]] | None = None,
        key: bytes | str | None = None,
        session: Session | None = None,
        entities: Iterable[str] | None = None,
        score_threshold: float = 0.0,
        extra_spans: Iterable[Iterable[Span] | None] | None = None,
        threads: int | None = None,
    ) -> list[RedactResult]:
        """`redact` over many texts, in input order, with one session for the whole batch (a new
        one unless you pass `session`): the same results as a loop calling `redact` with that
        session. Detection runs in parallel on up to `threads` threads (default: one per CPU,
        at most 8) with the GIL released. `extra_spans`, if given, has one entry (or None) per
        text."""
        return self._batch(
            texts, operators, key, session, entities, score_threshold, extra_spans, threads, 4
        )

    def _batch(
        self,
        texts: Iterable[str],
        operators: Mapping[str, Mapping[str, Any]] | None,
        key: bytes | str | None,
        session: Session | None,
        entities: Iterable[str] | None,
        score_threshold: float,
        extra_spans: Iterable[Iterable[Span] | None] | None,
        threads: int | None,
        stacklevel: int,
    ) -> list[RedactResult]:
        if isinstance(texts, str):
            raise TypeError("redact_batch takes a list of texts; for one text use redact()")
        batch = list(texts)
        for i, text in enumerate(batch):
            if not isinstance(text, str):
                raise TypeError(f"texts[{i}] is {type(text).__name__}, not str")
        if threads is not None and (not _is_index(threads) or threads < 1):
            raise ValueError("threads must be a positive whole number")
        if session is None:
            session = self._session(key)
        elif key is not None:
            raise ValueError("pass either key or session, not both (the session already has a key)")
        ops_json = None
        if operators is not None:
            ops_json = json.dumps({k: dict(v) for k, v in operators.items()})
        if self._needs_key(operators):
            session._warn_if_unkeyed(stacklevel=stacklevel)
        spans = None
        if extra_spans is not None:
            spans = []
            for i, s in enumerate(extra_spans):
                try:
                    spans.append(_spans(s))
                except ValueError as exc:
                    raise ValueError(f"texts[{i}]: {exc}") from None
        out = self._engine.redact_batch(
            batch,
            session._native,
            ops_json,
            _entity_list(entities),
            score_threshold,
            spans,
            threads or 0,
        )
        return out

    def redact_stream(
        self,
        chunks: "Chunks",
        *,
        operators: Mapping[str, Mapping[str, Any]] | None = None,
        key: bytes | str | None = None,
        session: Session | None = None,
        entities: Iterable[str] | None = None,
        score_threshold: float = 0.0,
        line_mode: bool = False,
        max_match: int | None = None,
    ) -> Iterator[Any]:
        """Redact text arriving in chunks: an iterable of str (yields str) or bytes (yields bytes;
        invalid UTF-8 becomes U+FFFD), or a text or binary file object. The output equals
        `redact` on the whole input, while only a bounded tail is held: `max_match` bytes
        (default: the longest match any detector reports; 16 KiB for built-ins, more for long
        rules or dictionary terms). A longer match makes the stream hold text until it ends;
        only chains of matches running past 16 x that tail (at least 1 MiB) may be cut. The GIL
        is released while each chunk is processed.

        `line_mode=True` cuts only after newlines and holds no tail: faster for logs, but a value
        spanning lines (a private key block) is missed when a batch boundary falls inside it.
        Errors and key warnings are raised here, not at the first chunk."""
        from redacto._stream import open_stream

        return open_stream(
            self,
            chunks,
            operators,
            key,
            session,
            entities,
            score_threshold,
            line_mode,
            max_match,
            stacklevel=4,
        )

    def redact_file(
        self,
        src: "PathOrFile",
        dst: "PathOrFile",
        *,
        operators: Mapping[str, Mapping[str, Any]] | None = None,
        key: bytes | str | None = None,
        session: Session | None = None,
        entities: Iterable[str] | None = None,
        score_threshold: float = 0.0,
        line_mode: bool = False,
        max_match: int | None = None,
    ) -> int:
        """Redact a file (path or file object) into another; returns the number of UTF-8 bytes of
        redacted output. Reads 1 MiB at a time with the GIL released; a `dst` path is written to
        a private temporary file beside it and replaced only on success (the new file gets
        owner-only permissions)."""
        from redacto._stream import redact_file

        options = {
            "operators": operators,
            "key": key,
            "session": session,
            "entities": entities,
            "score_threshold": score_threshold,
            "line_mode": line_mode,
            "max_match": max_match,
        }
        return redact_file(self, src, dst, options, stacklevel=4)

    @property
    def max_match(self) -> int:
        """Bytes a stream keeps whole across chunks by default."""
        return self._engine.max_match()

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
            session = self._session(key)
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
