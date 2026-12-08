"""Result types. Field names follow Presidio's, so code reading Presidio results reads these."""

from dataclasses import asdict, dataclass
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
