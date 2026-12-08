"""Result types. Field names follow Presidio's, so code reading Presidio results reads these."""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class RecognizerResult:
    """One detected entity. `start` and `end` are character offsets into the analyzed text."""

    entity_type: str
    start: int
    end: int
    score: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class OperatorResult:
    """One replacement. `start` and `end` are character offsets into the new text."""

    start: int
    end: int
    entity_type: str
    text: str
    operator: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class RedactResult:
    """The redacted text and every replacement made in it (Presidio's `EngineResult` shape)."""

    text: str
    items: list[OperatorResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"text": self.text, "items": [i.to_dict() for i in self.items]}
