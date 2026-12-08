__version__: str
KEY_CONTEXT: str

class Session:
    def __init__(
        self, key: bytes, hash_length: int = 8, token_format: str | None = None
    ) -> None: ...
    def __len__(self) -> int: ...

def char_offset(text: str, byte_index: int) -> int: ...
def entities() -> list[str]: ...
def analyze(
    text: str, entities: list[str] | None = None, score_threshold: float = 0.0
) -> list[tuple[str, int, int, float]]: ...
def redact(
    text: str,
    session: Session,
    operators_json: str | None = None,
    entities: list[str] | None = None,
    score_threshold: float = 0.0,
) -> tuple[str, list[tuple[int, int, str, str, str]]]: ...
