"""Streaming: redact iterables of text or bytes, file objects and files in bounded memory, with
the same output one-shot `redact` gives for the whole input."""

import io
import json
import os
import re
import tempfile
from collections.abc import Iterable, Iterator, Mapping
from contextlib import ExitStack
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any

if TYPE_CHECKING:
    from redacto._redactor import Redactor
    from redacto._session import Session

#: Bytes read from a file object per step.
BLOCK = 1 << 20
_SURROGATE = re.compile("[\ud800-\udfff]")

Chunks = Iterable[str] | Iterable[bytes] | IO[str] | IO[bytes]
PathOrFile = str | os.PathLike[str] | IO[str] | IO[bytes]


def _utf8(chunk: str) -> bytes:
    try:
        return chunk.encode("utf-8")
    except UnicodeEncodeError:  # lone surrogates: one U+FFFD each, as one-shot redaction reads them
        return _SURROGATE.sub("�", chunk).encode("utf-8")


def _pieces(chunks: Any) -> Iterator[Any]:
    """Chunks of a file object (by `read`) or an iterable; checked now, so a wrong type fails at
    the call."""
    read = getattr(chunks, "read", None)
    if callable(read):
        return _reads(read)
    try:
        return iter(chunks)
    except TypeError:
        raise TypeError(
            f"redact_stream takes an iterable of chunks or a file object, "
            f"not {type(chunks).__name__}"
        ) from None


def _reads(read: Any) -> Iterator[Any]:
    while True:
        piece = read(BLOCK)
        if piece is None:  # a non-blocking stream with nothing ready
            raise BlockingIOError("redact_stream needs a blocking file object; read() gave None")
        if not piece:
            return
        yield piece


def open_stream(
    redactor: "Redactor",
    chunks: Chunks,
    operators: Mapping[str, Mapping[str, Any]] | None,
    key: bytes | str | None,
    session: "Session | None",
    entities: Iterable[str] | None,
    score_threshold: float,
    line_mode: bool,
    max_match: int | None,
    stacklevel: int,
) -> Iterator[Any]:
    """Validate everything and start the native stream now (errors and key warnings surface at
    the call, not at the first `next`); the returned generator does the reading."""
    if isinstance(chunks, str | bytes | bytearray | memoryview):
        raise TypeError(
            "redact_stream takes an iterable of chunks or a file object; "
            "for one string use redact()"
        )
    if session is None:
        session = redactor._session(key)
    elif key is not None:
        raise ValueError("pass either key or session, not both (the session already has a key)")
    ops_json = None
    if operators is not None:
        ops_json = json.dumps({k: dict(v) for k, v in operators.items()})
    if redactor._needs_key(operators):
        session._warn_if_unkeyed(stacklevel=stacklevel)
    wanted = None if entities is None else list(entities)
    pieces = _pieces(chunks)
    native = redactor._engine.stream(
        session._native, ops_json, wanted, score_threshold, line_mode, max_match
    )
    return _run(native, pieces)


def _run(native: Any, pieces: Iterator[Any]) -> Iterator[Any]:
    text: bool | None = None
    for piece in pieces:
        if isinstance(piece, str):
            is_text, data = True, _utf8(piece)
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


def redact_file(
    redactor: "Redactor",
    src: PathOrFile,
    dst: PathOrFile,
    options: dict[str, Any],
    stacklevel: int,
) -> int:
    """Redact `src` into `dst`; returns the UTF-8 bytes written. A `dst` path to a regular file
    (through any symlink) is written to a private temporary file in the same directory and moved
    into place only when everything succeeded; devices and pipes (`/dev/null`, `/dev/stdout`) are
    written directly."""
    with ExitStack() as stack:
        fin: Any = (
            stack.enter_context(open(src, "rb")) if isinstance(src, str | os.PathLike) else src
        )
        tmp: str | None = None
        target: str | None = None
        if isinstance(dst, str | os.PathLike):
            target = os.path.realpath(dst)
            if os.path.exists(target) and not os.path.isfile(target):  # a device or pipe
                fout: Any = stack.enter_context(open(target, "wb"))
                target = None
            else:
                folder, name = os.path.split(target)
                fd, tmp = tempfile.mkstemp(
                    prefix=f".{name}.", suffix=".redacto-partial", dir=folder
                )
                fout = os.fdopen(fd, "wb")
        else:
            fout = dst
        text_out = isinstance(fout, io.TextIOBase)
        written = 0
        try:
            for piece in open_stream(redactor, fin, stacklevel=stacklevel + 1, **options):
                data = piece if isinstance(piece, bytes) else piece.encode("utf-8")
                written += len(data)
                fout.write(data.decode("utf-8") if text_out else data)
            if tmp is not None and target is not None:
                fout.close()
                os.replace(tmp, target)
                tmp = None
        finally:
            if tmp is not None:
                fout.close()
                Path(tmp).unlink(missing_ok=True)
        return written
