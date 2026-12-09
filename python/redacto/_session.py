"""Sessions and keys. A key makes pseudonyms stable across processes; keep it secret."""

import secrets
import threading
import warnings
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from redacto import _core

if TYPE_CHECKING:
    from redacto._stream import Chunks

#: A vault blob could not be made or read: wrong key, damaged or foreign data, or a token that
#: already stands for another value in this session. The message never names a value.
VaultError = _core.VaultError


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
    sure two values never share one. Thread-safe. `repr` never shows the key or any value.

    `key`: secret bytes or text; the same key gives the same pseudonyms in every process. Without
    one, a random per-process key is used (and a `NoKeyWarning` is emitted when it matters).

    The session's vault holds each pseudonym token it emitted with its original, in memory, so
    `restore` can turn an LLM reply back into the user's words. `ttl` (seconds) wipes the vault
    that long after its first entry, checked whenever the session is next used; `forget()` wipes
    it now. Variants of one value (`Jane@` and
    `jane@`) share a token and restore to the first spelling seen.
    """

    __slots__ = ("_native", "keyed")

    def __init__(
        self,
        key: bytes | str | None = None,
        *,
        hash_length: int = 8,
        token_format: str | None = None,
        ttl: float | None = None,
    ) -> None:
        self.keyed = key is not None
        raw = _key_bytes(key) if key is not None else _key_for_process()
        self._native = _core.Session(raw, hash_length, token_format)
        if ttl is not None:
            self._native.set_ttl(ttl)

    def __len__(self) -> int:
        return len(self._native)

    @property
    def vault_size(self) -> int:
        """Surrogates held (pseudonyms and synthetic values)."""
        return len(self._native)

    def restore(self, text: str) -> str:
        """`text` with every pseudonym token this session emitted turned back into its original;
        other text, and tokens it never emitted, stay as they are."""
        if not isinstance(text, str):
            raise TypeError(f"restore takes str, not {type(text).__name__}")
        return self._native.restore(text)

    def restore_stream(self, chunks: "Chunks") -> Iterator[Any]:
        """Restore text arriving in chunks (str yields str, bytes yields bytes, or a file object):
        the same output as `restore` on the whole text, with tokens split at any position. Only
        the longest token's length is held between chunks."""
        from redacto._stream import _pieces, _utf8

        if isinstance(chunks, str | bytes | bytearray | memoryview):
            raise TypeError(
                "restore_stream takes an iterable of chunks or a file object; "
                "for one string use restore()"
            )
        return _restore(self._native.restore_stream(), _pieces(chunks), _utf8)

    def forget(self) -> None:
        """Wipe every surrogate and original now (the native copies are zeroed; Python strings
        you still hold are not). Later restores leave tokens in place; pseudonyms stay the same,
        since they come from the key."""
        self._native.forget()

    def export_vault(self, key: bytes | str) -> bytes:
        """The vault's pseudonyms as one encrypted blob (XChaCha20-Poly1305) for your own store.
        `key`: a dedicated high-entropy secret of at least 16 bytes (it is not stretched, so not a
        password), not the pseudonym key."""
        return self._native.export_vault(_key_bytes(key))

    def import_vault(self, blob: bytes, key: bytes | str) -> int:
        """Add a blob's entries; returns how many were new. A wrong key, damaged or foreign data,
        or a token already standing for another value raises `VaultError` and adds nothing."""
        return self._native.import_vault(bytes(blob), _key_bytes(key))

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


def _restore(native: Any, pieces: Iterator[Any], utf8: Any) -> Iterator[Any]:
    text: bool | None = None
    for piece in pieces:
        if isinstance(piece, str):
            is_text, data = True, utf8(piece)
        elif isinstance(piece, bytes | bytearray | memoryview):
            is_text, data = False, bytes(piece)
        else:
            raise TypeError(f"stream chunks must be str or bytes, not {type(piece).__name__}")
        if text is None:
            text = is_text
        elif text != is_text:
            raise TypeError("a stream's chunks must be all str or all bytes")
        out = native.feed(data)
        if out:
            yield out.decode("utf-8") if text else out
    rest = native.finish()
    if rest:
        yield rest.decode("utf-8") if text else rest
