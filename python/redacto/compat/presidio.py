"""Presidio-compatible engines: move from Presidio by changing the import line.

    # from presidio_analyzer import AnalyzerEngine
    # from presidio_anonymizer import AnonymizerEngine
    from redacto.compat.presidio import AnalyzerEngine, AnonymizerEngine

Covered: `AnalyzerEngine.analyze(text, language, entities, score_threshold, allow_list)` and
`AnonymizerEngine.anonymize(text, analyzer_results, operators)` with the `replace`, `redact`,
`mask`, `hash` (SHA-256/512), `keep` and `custom` operators. Results print like Presidio's.

Not covered, and raising `NotImplementedError` that names the gap (silently returning nothing would
hide PII): entities redacto cannot detect (PERSON, LOCATION and other NER types; pass names from
your own model to `redacto.redact(..., extra_spans=...)` or use a dictionary), recognizer
registries, NLP engines, ad-hoc recognizers, context words, decision process, regex allow-lists,
`encrypt`/`decrypt` (see redacto's vault) and hash salts.

Differences: redacto's detectors are pattern-based, so `language` does not change results; overlaps
are resolved coverage-first (a span inside another is dropped, partial overlaps are trimmed so
nothing detected stays visible), where Presidio merges same-type overlaps; `items` are in text
order.
"""

import hashlib
import json
from collections.abc import Iterable, Mapping
from typing import Any

from redacto import _core
from redacto._redactor import Redactor

__all__ = [
    "AnalyzerEngine",
    "AnonymizerEngine",
    "EngineResult",
    "OperatorConfig",
    "OperatorResult",
    "RecognizerResult",
]

_OPERATORS = ("replace", "redact", "mask", "hash", "keep", "custom")


def _gap(what: str) -> NotImplementedError:
    return NotImplementedError(f"redacto.compat.presidio does not support {what}")


class RecognizerResult:
    """Presidio's `RecognizerResult`: one detected entity, character offsets."""

    def __init__(
        self,
        entity_type: str,
        start: int,
        end: int,
        score: float,
        analysis_explanation: Any = None,
        recognition_metadata: dict[str, Any] | None = None,
    ) -> None:
        self.entity_type = entity_type
        self.start = start
        self.end = end
        self.score = score
        self.analysis_explanation = analysis_explanation
        self.recognition_metadata = recognition_metadata or {}

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)

    def intersects(self, other: "RecognizerResult") -> int:
        """Number of characters the two spans share (0 if none)."""
        return max(0, min(self.end, other.end) - max(self.start, other.start))

    def contained_in(self, other: "RecognizerResult") -> bool:
        return self.start >= other.start and self.end <= other.end

    def contains(self, other: "RecognizerResult") -> bool:
        return other.contained_in(self)

    def equal_indices(self, other: "RecognizerResult") -> bool:
        return self.start == other.start and self.end == other.end

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, RecognizerResult):
            return NotImplemented
        return (self.entity_type, self.start, self.end, self.score) == (
            other.entity_type,
            other.start,
            other.end,
            other.score,
        )

    def __hash__(self) -> int:
        return hash((self.entity_type, self.start, self.end, self.score))

    def __repr__(self) -> str:
        return (
            f"type: {self.entity_type}, start: {self.start}, end: {self.end}, score: {self.score}"
        )

    __str__ = __repr__


class OperatorConfig:
    """Presidio's `OperatorConfig`: an operator name and its parameters."""

    def __init__(self, operator_name: str, params: dict[str, Any] | None = None) -> None:
        self.operator_name = operator_name
        self.params = params or {}

    @classmethod
    def from_json(cls, params: Mapping[str, Any]) -> "OperatorConfig":
        params = dict(params)
        return cls(str(params.pop("type")), params)

    def __repr__(self) -> str:
        return f"operator_name: {self.operator_name}, params: {self.params}"


class OperatorResult:
    """Presidio's `OperatorResult`: one replacement, character offsets into the new text."""

    def __init__(self, start: int, end: int, entity_type: str, text: str, operator: str) -> None:
        self.start = start
        self.end = end
        self.entity_type = entity_type
        self.text = text
        self.operator = operator

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, OperatorResult) and self.__dict__ == other.__dict__

    def __hash__(self) -> int:
        return hash(tuple(self.__dict__.values()))

    def __repr__(self) -> str:
        return str(self.to_dict())

    __str__ = __repr__


class EngineResult:
    """Presidio's `EngineResult`: the new text and one item per replacement."""

    def __init__(self, text: str = "", items: list[OperatorResult] | None = None) -> None:
        self.text = text
        self.items = items or []

    def to_json(self) -> str:
        return json.dumps({"text": self.text, "items": [i.to_dict() for i in self.items]})

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, EngineResult)
            and self.text == other.text
            and self.items == other.items
        )

    __hash__ = None  # type: ignore[assignment]

    def __repr__(self) -> str:
        items = ",\n    ".join(str(i) for i in self.items)
        return f"text: {self.text}\nitems:\n[\n    {items}\n]\n"

    __str__ = __repr__


class AnalyzerEngine:
    """Presidio's `AnalyzerEngine`, backed by redacto's detectors (or your `redactor`)."""

    def __init__(
        self,
        registry: Any = None,
        nlp_engine: Any = None,
        app_tracer: Any = None,
        log_decision_process: bool = False,
        default_score_threshold: float = 0,
        supported_languages: list[str] | None = None,
        context_aware_enhancer: Any = None,
        *,
        redactor: Redactor | None = None,
    ) -> None:
        for name, value in (
            ("a recognizer registry", registry),
            ("an NLP engine", nlp_engine),
            ("an app tracer", app_tracer),
            ("a context-aware enhancer", context_aware_enhancer),
        ):
            if value is not None:
                raise _gap(name)
        if log_decision_process:
            raise _gap("the decision process log")
        self.default_score_threshold = default_score_threshold
        self.supported_languages = supported_languages or ["en"]
        self._redactor = redactor if redactor is not None else Redactor()

    def get_supported_entities(self, language: str | None = None) -> list[str]:
        return list(self._redactor.detected_entities)

    def analyze(
        self,
        text: str,
        language: str,
        entities: list[str] | None = None,
        correlation_id: str | None = None,
        score_threshold: float | None = None,
        return_decision_process: bool = False,
        ad_hoc_recognizers: list[Any] | None = None,
        context: list[str] | None = None,
        allow_list: list[str] | None = None,
        allow_list_match: str = "exact",
        regex_flags: int | None = None,
        nlp_artifacts: Any = None,
    ) -> list[RecognizerResult]:
        """Find entities in `text`; results sorted by start."""
        if language not in self.supported_languages:
            raise ValueError(
                f"language {language!r} is not in supported_languages {self.supported_languages}"
            )
        for name, value in (
            ("ad-hoc recognizers", ad_hoc_recognizers),
            ("context words", context),
            ("NLP artifacts", nlp_artifacts),
            ("regex flags", regex_flags),
        ):
            if value is not None:
                raise _gap(name)
        if return_decision_process:
            raise _gap("return_decision_process")
        if allow_list is not None and allow_list_match != "exact":
            raise _gap(f"allow_list_match={allow_list_match!r} (only 'exact')")
        if not entities:
            entities = None  # Presidio: an empty list means every entity, never none
        if entities is not None:
            missing = [e for e in entities if e not in self._redactor.detected_entities]
            if missing:
                raise _gap(
                    f"detecting {missing}: redacto has no NER model; pass such spans from your own "
                    "model to redacto.redact(extra_spans=...) or list names in a dictionary"
                )
        threshold = self.default_score_threshold if score_threshold is None else score_threshold
        found = self._redactor.analyze(text, entities, threshold)
        allowed = set(allow_list or ())
        return [
            RecognizerResult(f.entity_type, f.start, f.end, f.score)
            for f in found
            if text[f.start : f.end] not in allowed
        ]


def _apply(name: str, params: Mapping[str, Any], entity: str, value: str) -> str:
    if name == "replace":
        new_value = params.get("new_value")
        return str(new_value) if new_value else f"<{entity}>"  # Presidio: empty means default
    if name == "redact":
        return ""
    if name == "keep":
        return value
    if name == "mask":
        char = str(params.get("masking_char", "*"))
        count = int(params.get("chars_to_mask", len(value)))
        if len(char) != 1 or count < 0:
            raise ValueError("mask needs a single masking_char and a non-negative chars_to_mask")
        n = min(count, len(value))
        if params.get("from_end", False):
            return value[: len(value) - n] + char * n
        return char * n + value[n:]
    if name == "hash":
        if params.get("salt") is not None:
            raise _gap("hash salts; use redacto's keyed 'hash' or 'pseudonym' operators")
        kind = params.get("hash_type", "sha256")
        if kind not in ("sha256", "sha512"):
            raise ValueError(f"hash_type must be sha256 or sha512, not {kind!r}")
        return hashlib.new(str(kind), value.encode("utf-8")).hexdigest()
    if name == "custom":
        fn = params.get("lambda")
        if not callable(fn):
            raise ValueError("custom operator needs a callable 'lambda' param")
        out = fn(value)
        if not isinstance(out, str):
            raise TypeError("custom operator's lambda must return a string")
        return out
    if name in ("encrypt", "decrypt"):
        raise _gap(f"the {name!r} operator; use redacto's session vault to restore values")
    raise ValueError(f"unknown operator {name!r} (supported: {', '.join(_OPERATORS)})")


class AnonymizerEngine:
    """Presidio's `AnonymizerEngine`: replace the given spans with the chosen operators."""

    def get_anonymizers(self) -> list[str]:
        return list(_OPERATORS)

    def anonymize(
        self,
        text: str,
        analyzer_results: Iterable[Any],
        operators: Mapping[str, OperatorConfig] | None = None,
        conflict_resolution: Any = None,
    ) -> EngineResult:
        """Apply `operators` (by entity type, or `"DEFAULT"`; default: replace with
        `<ENTITY_TYPE>`) to `analyzer_results` over `text`."""
        if conflict_resolution is not None:
            raise _gap("conflict_resolution strategies (redacto resolves coverage-first)")
        spans = [
            (str(r.entity_type), int(r.start), int(r.end), float(r.score)) for r in analyzer_results
        ]
        resolved = _core.resolve(text, spans)
        ops = dict(operators or {})
        default = ops.get("DEFAULT", OperatorConfig("replace"))
        pieces: list[str] = []
        items: list[OperatorResult] = []
        last = 0
        length = 0
        for name, config in ops.items():
            if not isinstance(config, OperatorConfig):
                raise TypeError(
                    f"operators[{name!r}] must be an OperatorConfig, not {type(config).__name__}"
                )
        for entity, start, end, _score in resolved:
            config = ops.get(entity, default)
            new = _apply(config.operator_name, config.params, entity, text[start:end])
            between = text[last:start]
            pieces.append(between)
            length += len(between)
            items.append(
                OperatorResult(length, length + len(new), entity, new, config.operator_name)
            )
            pieces.append(new)
            length += len(new)
            last = end
        pieces.append(text[last:])
        return EngineResult("".join(pieces), items)
