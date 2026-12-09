__version__: str
KEY_CONTEXT: str
DEFAULT_BATCH: int

class Session:
    def __init__(
        self, key: bytes, hash_length: int = 8, token_format: str | None = None
    ) -> None: ...
    def __len__(self) -> int: ...

class Engine:
    def __init__(self, config_json: str | None = None) -> None: ...
    def entities(self) -> list[str]: ...
    def detected_entities(self) -> list[str]: ...
    def token_style(self) -> tuple[str, int]: ...
    def operators_need_key(self) -> bool: ...
    def max_match(self) -> int: ...
    def stream(
        self,
        session: Session,
        operators_json: str | None = None,
        entities: list[str] | None = None,
        score_threshold: float = 0.0,
        line_mode: bool = False,
        max_match: int | None = None,
        batch: int | None = None,
    ) -> Stream: ...
    def analyze(
        self,
        text: str,
        entities: list[str] | None = None,
        score_threshold: float = 0.0,
        extra_spans: list[tuple[str, int, int, float]] | None = None,
    ) -> list[tuple[str, int, int, float]]: ...
    def redact(
        self,
        text: str,
        session: Session,
        operators_json: str | None = None,
        entities: list[str] | None = None,
        score_threshold: float = 0.0,
        extra_spans: list[tuple[str, int, int, float]] | None = None,
    ) -> tuple[str, list[tuple[int, int, str, str, str]]]: ...

class Stream:
    peak: int
    def feed(self, data: bytes) -> bytes: ...
    def finish(self) -> bytes: ...

def char_offset(text: str, byte_index: int) -> int: ...
def entities() -> list[str]: ...
def resolve(
    text: str, spans: list[tuple[str, int, int, float]]
) -> list[tuple[str, int, int, float]]: ...
