"""Framework-free pieces the web and logging integrations share: key settling, JSON walking with
field paths, and a line-by-line streaming redactor."""

import os
import warnings
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from redacto._redactor import Redactor
from redacto._session import NoKeyWarning, _key_for_process

Scrub = Callable[[str], str]


def key_from_env(key_env: str | None) -> str | None:
    """The key held by environment variable `key_env` (None when not asked for)."""
    if not key_env:
        return None
    key = os.environ.get(key_env)
    if not key:
        raise ValueError(f"environment variable {key_env!r} is not set or empty")
    return key


def settle_key(
    redactor: Redactor,
    operator_sets: Iterable[Mapping[str, Mapping[str, Any]] | None],
    key: bytes | str | None,
    who: str,
    stacklevel: int = 3,
) -> bytes | str | None:
    """Decide the key once, at setup: warning per request or record would flood logs (and loop
    back through `logging.captureWarnings`). Keyless keyed setups get the per-process key."""
    if key is not None or redactor._has_key():
        return key
    if any(redactor._needs_key(ops) for ops in operator_sets):
        warnings.warn(
            f"{who} has no key (set key_env): pseudonyms, hashes and synthetic values are "
            "stable only within this process",
            NoKeyWarning,
            stacklevel=stacklevel,
        )
        return _key_for_process()
    return None


Path = tuple[str, ...]


def parse_fields(fields: Sequence[str] | None) -> list[Path] | None:
    """`["messages.*.content", "user.email"]` → paths; `*` matches any key or list item."""
    if fields is None:
        return None
    if isinstance(fields, str):
        raise TypeError("fields must be a list of dotted paths, not a single string")
    paths = [tuple(f.split(".")) for f in fields]
    for f, p in zip(fields, paths, strict=True):
        if not f or any(not part for part in p):
            raise ValueError(f"bad field path {f!r} (use dotted names, * for any key or item)")
    return paths


def _all_strings(value: Any, scrub: Scrub) -> Any:
    """Every string value, at any depth (an explicit stack: deep input never fails open)."""
    if isinstance(value, str):
        return scrub(value)
    if not isinstance(value, dict | list):
        return value
    root: dict[Any, Any] | list[Any] = dict(value) if isinstance(value, dict) else list(value)
    stack = [root]
    while stack:
        node = stack.pop()
        keys = list(node.keys()) if isinstance(node, dict) else range(len(node))
        for k in keys:
            v = node[k]
            if isinstance(v, str):
                node[k] = scrub(v)
            elif isinstance(v, dict | list):
                copy: dict[Any, Any] | list[Any] = dict(v) if isinstance(v, dict) else list(v)
                node[k] = copy
                stack.append(copy)
    return root


def _at_path(value: Any, path: Path, scrub: Scrub) -> Any:
    if not path:
        return _all_strings(value, scrub)
    head, rest = path[0], path[1:]
    if isinstance(value, dict):
        return {k: (_at_path(v, rest, scrub) if head in ("*", k) else v) for k, v in value.items()}
    if isinstance(value, list):
        if head == "*":
            return [_at_path(v, rest, scrub) for v in value]
        if head.isdigit() and int(head) < len(value):
            i = int(head)
            return [*value[:i], _at_path(value[i], rest, scrub), *value[i + 1 :]]
    return value


def redact_json(value: Any, scrub: Scrub, paths: list[Path] | None) -> Any:
    """Redact string values (keys stay: they are the schema) everywhere, or only under `paths`."""
    if paths is None:
        return _all_strings(value, scrub)
    for path in paths:
        value = _at_path(value, path, scrub)
    return value


class LineStreamer:
    """Redacts a byte stream line by line, holding at most one line (or `max_line` bytes).

    Values never span a line break in the formats this serves (text, NDJSON, server-sent events),
    so the complete lines on hand are redacted together in one call. A line longer than
    `max_line` is cut at its last space or tab (or, with none, on a UTF-8 character boundary)
    and redacted in pieces. `scrub` maps bytes to bytes (it owns the charset).
    """

    def __init__(self, scrub: Callable[[bytes], bytes], max_line: int) -> None:
        self._scrub = scrub
        self._max = max(1, max_line)
        self._held = bytearray()
        #: Most bytes held at once (tests check streaming stays bounded).
        self.peak = 0

    def _cut(self) -> int:
        held = self._held
        cut = held.rfind(b"\n") + 1
        if cut or len(held) <= self._max:
            return cut
        space = max(held.rfind(b" ", 0, self._max), held.rfind(b"\t", 0, self._max))
        if space > 0:
            return space + 1
        cut = self._max
        while cut > 0 and held[cut] & 0xC0 == 0x80:  # never split a UTF-8 character
            cut -= 1
        return cut or self._max

    def feed(self, chunk: bytes) -> bytes:
        self._held += chunk
        self.peak = max(self.peak, len(self._held))
        out = []
        while cut := self._cut():
            ready = bytes(self._held[:cut])
            del self._held[:cut]
            out.append(self._scrub(ready))
        return b"".join(out)

    def close(self) -> bytes:
        rest = bytes(self._held)
        self._held.clear()
        return self._scrub(rest) if rest else b""
