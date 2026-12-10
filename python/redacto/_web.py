"""Framework-free pieces the web and logging integrations share: key settling, JSON walking with
field paths, a line-by-line streaming redactor, routing rules and body kinds."""

import codecs
import fnmatch
import json
import os
import re
import warnings
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from redacto._redactor import Redactor
from redacto._session import NoKeyWarning, _key_for_process

Scrub = Callable[[str], str]
Operators = Mapping[str, Mapping[str, Any]]


_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def env_name_shown(name: str) -> str:
    """How an environment variable's name may appear in an error: only if it looks like a name,
    so a key passed by mistake where its variable's name belongs is never echoed."""
    return repr(name) if _ENV_NAME.fullmatch(name) else "(a value that is not a variable name)"


def key_from_env(key_env: str | None) -> str | None:
    """The key held by environment variable `key_env` (None when not asked for)."""
    if not key_env:
        return None
    key = os.environ.get(key_env)
    if not key:
        raise ValueError(f"environment variable {env_name_shown(key_env)} is not set or empty")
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
    """Every string value, at any depth (an explicit stack: deep input never fails open).
    Tuples come back as lists, as JSON would have them."""
    if isinstance(value, str):
        return scrub(value)
    if not isinstance(value, dict | list | tuple):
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
            elif isinstance(v, dict | list | tuple):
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


# --- routing rules and body kinds (shared by the web integrations) --------------------------


@dataclass(frozen=True)
class Rule:
    """Which routes to redact and how. `path` is a glob on the URL path (`/v1/*`, `*`);
    `methods` None means all. `fields` are dotted JSON paths (`messages.*.content`, `*` for any
    key or item); None means every string value. `operators` replace the middleware's.
    Shared by the FastAPI and Django integrations."""

    path: str = "*"
    methods: Sequence[str] | None = None
    request: bool = True
    response: bool = True
    fields: Sequence[str] | None = None
    operators: Operators | None = None
    _paths: list[Path] | None = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if isinstance(self.methods, str):
            raise TypeError("methods must be a list such as ['POST'], not a string")
        if self.methods is not None:
            object.__setattr__(self, "methods", tuple(m.upper() for m in self.methods))
        object.__setattr__(self, "_paths", parse_fields(self.fields))

    def matches(self, path: str, method: str) -> bool:
        return fnmatch.fnmatchcase(path, self.path) and (
            self.methods is None or method in self.methods
        )


_JSON, _NDJSON, _SSE, _TEXT = "json", "ndjson", "sse", "text"
_LINES = re.compile(r"[^\n]*\n|[^\n]+")


def _header(headers: Iterable[tuple[bytes, bytes]], name: bytes) -> str | None:
    for k, v in headers:
        if k.lower() == name:
            return v.decode("latin-1")
    return None


def _charset_param(content_type: str | None) -> str | None:
    """The `charset` parameter of a Content-Type, if one is given."""
    _, _, params = (content_type or "").partition(";")
    for param in params.split(";"):
        name, _, value = param.partition("=")
        if name.strip().lower() == "charset" and value.strip():
            return value.strip().strip('"')
    return None


def _kind(content_type: str | None) -> tuple[str | None, str]:
    """(body kind or None for "leave alone", charset)."""
    if not content_type:
        return None, "utf-8"
    media = content_type.partition(";")[0].strip().lower()
    charset = _charset_param(content_type) or "utf-8"
    if media == "text/event-stream":
        return _SSE, charset
    if media in ("application/x-ndjson", "application/jsonl", "application/x-jsonlines"):
        return _NDJSON, charset
    if media == "application/json" or (
        media.startswith("application/") and media.endswith("+json")
    ):
        return _JSON, charset
    if media.startswith("text/"):
        return _TEXT, charset
    return None, charset


def _codec(charset: str) -> str:
    """The charset's codec if it is a text encoding (not base64, rot13, ...), else UTF-8."""
    try:
        name = codecs.lookup(charset).name
        "a".encode(name).decode(name)
    except (LookupError, ValueError):
        return "utf-8"
    return name


def _compressed(headers: Iterable[tuple[bytes, bytes]]) -> bool:
    encoding = _header(headers, b"content-encoding")
    return bool(encoding) and encoding.strip().lower() != "identity"  # type: ignore[union-attr]


def _dump(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _json_scrub(scrub: Scrub, paths: list[Path] | None) -> Callable[[str], str]:
    """Scrub one JSON document (field-aware); invalid JSON is scrubbed as text."""

    def run(text: str) -> str:
        try:
            return _dump(redact_json(json.loads(text), scrub, paths))
        except (ValueError, RecursionError):
            return scrub(text)  # invalid or too deep to parse: redact it as text

    return run


def _lines_scrub(scrub: Scrub, paths: list[Path] | None, kind: str) -> Callable[[str], str]:
    """Scrub complete lines. NDJSON lines and SSE `data:` lines holding JSON are redacted
    field-aware, one by one; runs of other lines go to `scrub` together (one call)."""
    if kind not in (_NDJSON, _SSE):
        return scrub
    one = _json_scrub(scrub, paths)

    def as_json(line: str) -> str | None:
        body = line.rstrip("\r\n")
        if kind == _NDJSON:
            return one(body) + line[len(body) :] if body.strip() else None
        if body.startswith("data:"):
            payload = body[5:].lstrip(" ")
            if payload.startswith(("{", "[")):
                return "data: " + one(payload) + line[len(body) :]
        return None

    def run(text: str) -> str:
        out: list[str] = []
        plain: list[str] = []
        for line in _LINES.findall(text):  # only \n ends a line (not U+2028 and friends)
            done = as_json(line)
            if done is None:
                plain.append(line)
                continue
            if plain:
                out.append(scrub("".join(plain)))
                plain.clear()
            out.append(done)
        if plain:
            out.append(scrub("".join(plain)))
        return "".join(out)

    return run


def _whole_scrub(scrub: Scrub, paths: list[Path] | None, kind: str) -> Callable[[str], str]:
    if kind == _JSON:
        return _json_scrub(scrub, paths)
    return _lines_scrub(scrub, paths, kind)


def _encode(scrubber: Callable[[str], str], charset: str) -> Callable[[bytes], bytes]:
    codec = _codec(charset)
    return lambda data: scrubber(data.decode(codec, "replace")).encode(codec, "replace")


class BodyRefusedError(Exception):
    """A request body that cannot be redacted safely: answer `status` and never pass it on."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


_ASCII_PROBE = 'Az09 @.:+-_{}[]"\\/\n'


def _request_codec(charset: str) -> str:
    """The codec of a request's declared text charset. It must be a text encoding that keeps
    ASCII as ASCII (UTF-8, Latin-1...): in UTF-16 or EBCDIC the detectors would see nothing."""
    try:
        name = codecs.lookup(charset).name
        same = _ASCII_PROBE.encode(name) == _ASCII_PROBE.encode("ascii")
    except (LookupError, ValueError):
        same = False
    if not same:
        raise BodyRefusedError(415, "Unsupported request charset")
    return name


def _request_json(raw: bytes, charset: str | None) -> tuple[Any, str]:
    """(value, encoding) of a JSON request body, read the way frameworks read it: from the
    bytes, the encoding detected (UTF-8/16/32, BOM) whatever the header says. A declared
    charset must decode the bytes to the same text, or two parsers could see different data."""
    try:
        encoding = json.detect_encoding(raw)
        text = raw.decode(encoding)
    except UnicodeDecodeError:
        raise BodyRefusedError(400, "Request body is not valid JSON") from None
    if charset is not None:
        try:
            declared = raw.decode(codecs.lookup(charset).name)
        except (LookupError, ValueError):
            declared = None
        if declared is None or declared.lstrip("\ufeff") != text.lstrip("\ufeff"):
            raise BodyRefusedError(415, "Request body does not match its declared charset")
    try:
        return json.loads(text), encoding
    except (ValueError, RecursionError):
        raise BodyRefusedError(400, "Request body is not valid JSON") from None


def redact_request_body(
    raw: bytes, content_type: str | None, scrub: Scrub, paths: list[Path] | None
) -> bytes | None:
    """The redacted request body, or None to leave it as it is (an untyped binary upload).
    Raises `BodyRefusedError` when it cannot be redacted safely: it never passes on unredacted.

    JSON (and untyped bodies, which frameworks parse as JSON) is parsed from the bytes, so
    escapes and UTF-16/32 are seen as the application will see them; invalid JSON is refused.
    Text bodies need an ASCII-compatible charset and must decode cleanly."""
    if not raw:
        return raw
    kind = _kind(content_type)[0] if content_type else _JSON
    charset = _charset_param(content_type)
    if kind == _JSON:
        try:
            value, encoding = _request_json(raw, charset)
        except BodyRefusedError:
            if content_type:
                raise
            try:  # untyped and not JSON: UTF-8 text is redacted, anything else is binary
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                return None
            return None if "\x00" in text else scrub(text).encode("utf-8")
        try:
            return _dump(redact_json(value, scrub, paths)).encode(encoding)
        except RecursionError:  # parsed, but too deep to write back out: refused, never passed on
            raise BodyRefusedError(400, "Request body is nested too deeply") from None
    if kind is None:
        return None
    codec = _request_codec(charset or "utf-8")
    try:
        text = raw.decode(codec)
    except UnicodeDecodeError:
        raise BodyRefusedError(400, f"Request body is not valid {codec}") from None
    return _lines_scrub(scrub, paths, kind)(text).encode(codec)


def pick_rule(rules: Sequence[Rule], exclude: Sequence[str], path: str, method: str) -> Rule | None:
    """The first rule matching path and method, unless an `exclude` glob matches the path."""
    if any(fnmatch.fnmatchcase(path, g) for g in exclude):
        return None
    return next((r for r in rules if r.matches(path, method)), None)
