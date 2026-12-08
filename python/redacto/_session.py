"""Sessions and keys. A key makes pseudonyms stable across processes; keep it secret."""

import secrets
import threading
import warnings

from redacto import _core


class NoKeyWarning(UserWarning):
    """Pseudonyms, hashes or synthetic values were made without a key: they are stable only
    within this process."""


_process_key: bytes | None = None
_lock = threading.Lock()


def _key_for_process() -> bytes:
    global _process_key
    with _lock:
        if _process_key is None:
            _process_key = secrets.token_bytes(32)
        return _process_key


def _key_bytes(key: bytes | str) -> bytes:
    if isinstance(key, str):
        key = key.encode("utf-8")
    if not key:
        raise ValueError("key must not be empty")
    return key


class Session:
    """Keeps one surrogate per value across calls (a conversation, a request, a batch) and makes
    sure two values never share one. Thread-safe. `repr` never shows the key.

    `key`: secret bytes or text; the same key gives the same pseudonyms in every process. Without
    one, a random per-process key is used (and a `NoKeyWarning` is emitted when it matters).
    """

    __slots__ = ("_native", "keyed")

    def __init__(
        self,
        key: bytes | str | None = None,
        *,
        hash_length: int = 8,
        token_format: str | None = None,
    ) -> None:
        self.keyed = key is not None
        raw = _key_bytes(key) if key is not None else _key_for_process()
        self._native = _core.Session(raw, hash_length, token_format)

    def __len__(self) -> int:
        return len(self._native)

    def __repr__(self) -> str:
        return f"Session({len(self)} surrogates)"

    def _warn_if_unkeyed(self, stacklevel: int = 3) -> None:
        if not self.keyed:
            warnings.warn(
                "no key given: pseudonyms, hashes and synthetic values are random per process; "
                "pass key=... for stable ones",
                NoKeyWarning,
                stacklevel=stacklevel,
            )
