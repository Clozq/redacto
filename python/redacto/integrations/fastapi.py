"""FastAPI and Starlette integration: redact request and response bodies, keep one session per
conversation. Needs `pip install 'redacto[fastapi]'`.

Every route, both directions, all string values::

    from fastapi import Depends, FastAPI
    from redacto.integrations.fastapi import RedactoMiddleware, Rule, redacto_session

    app = FastAPI()
    app.add_middleware(
        RedactoMiddleware,
        rules=[Rule("/v1/chat/*", methods=["POST"], response=False, fields=["messages.*.content"])],
        operators={"DEFAULT": {"type": "pseudonym"}},
        key_env="REDACTO_KEY",
    )

    @app.post("/v1/chat/completions")
    async def chat(body: dict, session: Annotated[Session, Depends(redacto_session)]): ...

Requests carrying `X-Conversation-Id` share one session, so a value gets the same pseudonym on
every turn of a chat. Use unguessable conversation ids (random UUIDs): anyone who can send a
known id joins that conversation's session. Put compression (`GZipMiddleware`) outside this
middleware; it leaves compressed bodies alone.

Streamed text, NDJSON and server-sent events are redacted line by line: a value split across
chunks is still found, but a value that spans a line break (a private key block) is not.
"""

import codecs
import fnmatch
import functools
import inspect
import json
import re
import threading
import time
import warnings
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Iterable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
from typing import Any, TypeVar, overload

from redacto._optional import require
from redacto._redactor import Redactor
from redacto._session import Session
from redacto._web import (
    LineStreamer,
    Path,
    Scrub,
    key_from_env,
    parse_fields,
    redact_json,
    settle_key,
)

starlette = require("starlette", "fastapi")

from starlette.requests import Request  # noqa: E402
from starlette.responses import Response  # noqa: E402

__all__ = ["RedactoMiddleware", "Rule", "SessionStore", "redact_response", "redacto_session"]

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]
Operators = Mapping[str, Mapping[str, Any]]

_STATE_KEY = "redacto_session"
_MAX_CONVERSATION_ID = 256
_MiB = 1024 * 1024


# --- sessions --------------------------------------------------------------------------------


class SessionStore:
    """Sessions by conversation id: at most `max_sessions` (least recently used go first), each
    dropped `ttl` seconds after its last use. Thread-safe. Ids are kept in memory only."""

    def __init__(self, max_sessions: int = 10_000, ttl: float = 3600.0) -> None:
        if max_sessions < 1 or ttl <= 0:
            raise ValueError("max_sessions must be >= 1 and ttl > 0")
        self.max_sessions = max_sessions
        self.ttl = ttl
        self._items: OrderedDict[str, tuple[float, Session]] = OrderedDict()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._items)

    def __repr__(self) -> str:
        return f"SessionStore({len(self)}/{self.max_sessions} sessions, ttl={self.ttl:g}s)"

    def get(self, conversation_id: str, factory: Callable[[], Session]) -> Session:
        """The session for this id, made with `factory` if it is new or expired."""
        now = time.monotonic()
        with self._lock:
            found = self._items.pop(conversation_id, None)
            session = found[1] if found and now - found[0] < self.ttl else factory()
            self._items[conversation_id] = (now, session)
            while len(self._items) > self.max_sessions:
                self._items.popitem(last=False)
            # Expired entries sit at the old end: drop them as we pass.
            while self._items:
                oldest = next(iter(self._items.values()))
                if now - oldest[0] < self.ttl:
                    break
                self._items.popitem(last=False)
            return session


def redacto_session(request: Request) -> Session:
    """FastAPI dependency: the session `RedactoMiddleware` chose for this request
    (`session: Annotated[Session, Depends(redacto_session)]`)."""
    session = request.scope.get("state", {}).get(_STATE_KEY)
    if session is None:
        raise RuntimeError("redacto_session needs RedactoMiddleware on this app and route")
    return session  # type: ignore[no-any-return]


# --- rules -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    """Which routes to redact and how. `path` is a glob on the URL path (`/v1/*`, `*`);
    `methods` None means all. `fields` are dotted JSON paths (`messages.*.content`, `*` for any
    key or item); None means every string value. `operators` replace the middleware's."""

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


# --- body kinds ------------------------------------------------------------------------------

_JSON, _NDJSON, _SSE, _TEXT = "json", "ndjson", "sse", "text"
_LINES = re.compile(r"[^\n]*\n|[^\n]+")


def _header(headers: Iterable[tuple[bytes, bytes]], name: bytes) -> str | None:
    for k, v in headers:
        if k.lower() == name:
            return v.decode("latin-1")
    return None


def _kind(content_type: str | None) -> tuple[str | None, str]:
    """(body kind or None for "leave alone", charset)."""
    if not content_type:
        return None, "utf-8"
    media, _, params = content_type.partition(";")
    media = media.strip().lower()
    charset = "utf-8"
    for param in params.split(";"):
        name, _, value = param.partition("=")
        if name.strip().lower() == "charset" and value.strip():
            charset = value.strip().strip('"')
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


def _set_length(
    headers: list[tuple[bytes, bytes]], length: int | None
) -> list[tuple[bytes, bytes]]:
    kept = [
        (k, v) for k, v in headers if k.lower() not in (b"content-length", b"transfer-encoding")
    ]
    if length is not None:
        kept.append((b"content-length", str(length).encode()))
    return kept


async def _plain(send: Send, status: int, detail: str) -> None:
    body = _dump({"detail": detail}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), *_set_length([], len(body))],
        }
    )
    await send({"type": "http.response.body", "body": body})


# --- middleware ------------------------------------------------------------------------------


class RedactoMiddleware:
    """Pure ASGI middleware for FastAPI and Starlette.

    - `redactor`: a `redacto.Redactor` (default: built-in detectors).
    - `rules`: list of `Rule`; the first that matches path and method applies. Default: one rule
      for every route, both directions, all strings. Unmatched requests pass untouched.
    - `exclude`: path globs never touched (health checks, docs).
    - `operators`: operators for rules that give none, e.g. `{"DEFAULT": {"type": "pseudonym"}}`.
    - `key_env`: name of the environment variable holding the pseudonym key.
    - `max_body`: largest request body read (bigger ones get 413, never pass unredacted) and
      largest response redacted whole; bigger and streamed responses go line by line.
    - `conversation_header`: request header naming a conversation (one session per id).
    - `sessions`: a `SessionStore` (default: 10,000 sessions, one hour each).
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        redactor: Redactor | None = None,
        rules: Sequence[Rule] | None = None,
        exclude: Iterable[str] = (),
        operators: Operators | None = None,
        key_env: str | None = None,
        max_body: int = 10 * _MiB,
        conversation_header: str | None = "x-conversation-id",
        sessions: SessionStore | None = None,
    ) -> None:
        if max_body < 1:
            raise ValueError("max_body must be at least 1 byte")
        self.app = app
        key: bytes | str | None = key_from_env(key_env)
        self._redactor = redactor if redactor is not None else Redactor(key=key)
        self._rules = tuple(rules) if rules is not None else (Rule(),)
        if not all(isinstance(r, Rule) for r in self._rules):
            raise TypeError("rules must be redacto.integrations.fastapi.Rule objects")
        self._exclude = tuple(exclude)
        if isinstance(exclude, str):
            raise TypeError("exclude must be a list of path globs, not a single string")
        self._operators = dict(operators) if operators is not None else None
        self._key = settle_key(
            self._redactor,
            [self._operators, *(r.operators for r in self._rules)],
            key,
            "RedactoMiddleware",
        )
        self._max_body = max_body
        self._header = conversation_header.lower().encode() if conversation_header else None
        self._sessions = sessions if sessions is not None else SessionStore()
        self._warned_compressed = False

    def __repr__(self) -> str:
        return f"RedactoMiddleware({self._redactor!r}, {len(self._rules)} rules)"

    def _rule(self, path: str, method: str) -> Rule | None:
        if any(fnmatch.fnmatchcase(path, g) for g in self._exclude):
            return None
        return next((r for r in self._rules if r.matches(path, method)), None)

    def _session(self, headers: list[tuple[bytes, bytes]]) -> Session:
        new = functools.partial(self._redactor._session, self._key)
        conversation = _header(headers, self._header) if self._header else None
        if conversation and len(conversation) <= _MAX_CONVERSATION_ID:
            return self._sessions.get(conversation, new)
        return new()

    def _warn_compressed(self) -> None:
        if not self._warned_compressed:
            self._warned_compressed = True
            warnings.warn(
                "RedactoMiddleware left a compressed response body alone; add compression "
                "outside (after) RedactoMiddleware so it sees plain bodies",
                RuntimeWarning,
                stacklevel=2,
            )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        rule = self._rule(scope.get("path", ""), scope.get("method", "GET"))
        if rule is None:
            await self.app(scope, receive, send)
            return
        session = self._session(scope.get("headers", []))
        ops = rule.operators if rule.operators is not None else self._operators

        def scrub(text: str) -> str:
            return self._redactor.redact(text, operators=ops, session=session).text

        # The state dict is shared on purpose: what the route sets stays visible outside.
        scope.setdefault("state", {})[_STATE_KEY] = session
        scope = dict(scope)

        if rule.request:
            prepared = await self._request(scope, receive, send, scrub, rule)
            if prepared is None:
                return
            scope, receive = prepared
        if rule.response and scope.get("method") != "HEAD":
            # File responses must come through `send` as body bytes, not a path the server reads.
            extensions = dict(scope.get("extensions") or {})
            extensions.pop("http.response.pathsend", None)
            extensions.pop("http.response.zerocopysend", None)
            scope["extensions"] = extensions
            # A byte range of a redacted body is meaningless, and multipart/byteranges replies
            # would slip past redaction: ask for whole bodies only.
            scope["headers"] = [
                (k, v)
                for k, v in scope.get("headers", [])
                if k.lower() not in (b"range", b"if-range")
            ]
            send = _ResponseRedactor(self, send, scrub, rule._paths).send
        await self.app(scope, receive, send)

    async def _request(
        self, scope: Scope, receive: Receive, send: Send, scrub: Scrub, rule: Rule
    ) -> tuple[Scope, Receive] | None:
        headers: list[tuple[bytes, bytes]] = list(scope.get("headers", []))
        content_type = _header(headers, b"content-type")
        # FastAPI parses a body without Content-Type as JSON, so such bodies are redacted too.
        kind, charset = _kind(content_type) if content_type else (_JSON, "utf-8")
        if kind is None:
            return scope, receive
        if _compressed(headers):
            await _plain(send, 415, "Compressed request bodies cannot be redacted")
            return None
        declared = _header(headers, b"content-length")
        if declared and declared.strip().isdigit() and int(declared) > self._max_body:
            await _plain(send, 413, "Request body too large")
            return None
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return None
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self._max_body:
                await _plain(send, 413, "Request body too large")
                return None
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        raw = b"".join(chunks)
        if not content_type:
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError:  # untyped binary upload: not text, leave it
                return scope, _replay(raw, receive)
        body = _encode(_whole_scrub(scrub, rule._paths, kind), charset)(raw) if raw else raw
        scope["headers"] = _set_length(headers, len(body))
        return scope, _replay(body, receive)


def _replay(body: bytes, receive: Receive) -> Receive:
    """A `receive` that hands over `body` once, then defers to the real one (disconnects)."""
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


class _ResponseRedactor:
    """Wraps `send` for one response: buffers small bodies to redact them whole, and streams
    the rest line by line."""

    def __init__(
        self, owner: RedactoMiddleware, send: Send, scrub: Scrub, paths: list[Path] | None
    ) -> None:
        self._owner = owner
        self._send = send
        self._scrub = scrub
        self._paths = paths
        self._mode = "pass"  # pass | buffer | stream
        self._start: Message | None = None
        self._chunks: list[bytes] = []
        self._size = 0
        self._kind = _TEXT
        self._charset = "utf-8"
        self._stream: LineStreamer | None = None

    async def send(self, message: Message) -> None:
        kind = message["type"]
        if kind == "http.response.start":
            await self._begin(message)
        elif kind == "http.response.body" and self._mode != "pass":
            await self._body(message)
        elif kind in ("http.response.pathsend", "http.response.zerocopysend") and (
            self._mode != "pass"
        ):
            raise RuntimeError("RedactoMiddleware cannot redact a file sent by path; send bytes")
        else:
            await self._send(message)

    async def _begin(self, message: Message) -> None:
        headers: list[tuple[bytes, bytes]] = list(message.get("headers", []))
        kind, charset = _kind(_header(headers, b"content-type"))
        status = message.get("status", 200)
        if kind is None or status in (204, 304) or status < 200:
            await self._send(message)
            return
        if _compressed(headers):
            self._owner._warn_compressed()
            await self._send(message)
            return
        self._kind, self._charset, self._start = kind, charset, message
        declared = _header(headers, b"content-length")
        length = int(declared) if declared and declared.strip().isdigit() else None
        small = length is not None and length <= self._owner._max_body
        if kind in (_SSE, _NDJSON) or (kind == _TEXT and not small):
            await self._begin_stream()
        elif kind == _JSON and length is not None and not small:
            await self._begin_stream()  # too big to parse whole: redact its text in pieces
        else:
            self._mode = "buffer"

    async def _begin_stream(self) -> None:
        assert self._start is not None
        # JSON too big to parse whole is redacted as text, piece by piece.
        scrubber = (
            self._scrub
            if self._kind == _JSON
            else _lines_scrub(self._scrub, self._paths, self._kind)
        )
        self._stream = LineStreamer(_encode(scrubber, self._charset), self._owner._max_body)
        self._mode = "stream"
        start = dict(self._start)
        start["headers"] = _set_length(list(start.get("headers", [])), None)
        await self._send(start)

    async def _body(self, message: Message) -> None:
        chunk: bytes = message.get("body", b"")
        more = bool(message.get("more_body", False))
        if self._mode == "buffer":
            self._chunks.append(chunk)
            self._size += len(chunk)
            if self._size <= self._owner._max_body:
                if not more:
                    await self._finish_buffer()
                return
            # Grew past the cap without a declared length: stream what is held and the rest.
            held = b"".join(self._chunks)
            self._chunks.clear()
            await self._begin_stream()
            chunk = held
        assert self._stream is not None
        out = self._stream.feed(chunk)
        if not more:
            out += self._stream.close()
        if out or not more:
            await self._send({"type": "http.response.body", "body": out, "more_body": more})

    async def _finish_buffer(self) -> None:
        assert self._start is not None
        raw = b"".join(self._chunks)
        self._chunks.clear()
        whole = _encode(_whole_scrub(self._scrub, self._paths, self._kind), self._charset)
        body = whole(raw) if raw else raw
        start = dict(self._start)
        start["headers"] = _set_length(list(start.get("headers", [])), len(body))
        await self._send(start)
        await self._send({"type": "http.response.body", "body": body, "more_body": False})


# --- decorator -------------------------------------------------------------------------------

F = TypeVar("F", bound=Callable[..., Any])


def _jsonable(value: Any) -> Any:
    """JSON types all the way down (nested models, dataclasses, tuples), as FastAPI would."""
    if isinstance(value, str):
        return value
    try:
        from fastapi.encoders import jsonable_encoder
    except ImportError:  # Starlette alone: top-level models only
        return value.model_dump(mode="json") if hasattr(value, "model_dump") else value
    return jsonable_encoder(value)


@overload
def redact_response(func: F, /) -> F: ...


@overload
def redact_response(
    *,
    redactor: Redactor | None = None,
    fields: Sequence[str] | None = None,
    operators: Operators | None = None,
    key_env: str | None = None,
) -> Callable[[F], F]: ...


def redact_response(
    func: F | None = None,
    *,
    redactor: Redactor | None = None,
    fields: Sequence[str] | None = None,
    operators: Operators | None = None,
    key_env: str | None = None,
) -> Any:
    """Redact one route's return value: a str, or anything FastAPI can encode (dicts, lists,
    Pydantic models and dataclasses, nested), turned into JSON types first. Declare response
    models with plain `str` fields, since tokens are not valid emails. Response objects pass
    through untouched. Use bare (`@redact_response`) or with options; sync and async routes keep
    their signatures, so dependencies still work."""
    paths = parse_fields(fields)
    key: bytes | str | None = key_from_env(key_env)
    chosen = redactor if redactor is not None else Redactor(key=key)
    ops = dict(operators) if operators is not None else None
    key = settle_key(chosen, [ops], key, "redact_response")

    def redact_value(value: Any) -> Any:
        if isinstance(value, Response):
            return value
        session = chosen._session(key)

        def scrub(text: str) -> str:
            return chosen.redact(text, operators=ops, session=session).text

        value = _jsonable(value)
        if isinstance(value, str):
            return scrub(value)
        return redact_json(value, scrub, paths)

    def wrap(route: F) -> F:
        if inspect.iscoroutinefunction(route):

            @functools.wraps(route)
            async def async_route(*args: Any, **kwargs: Any) -> Any:
                return redact_value(await route(*args, **kwargs))

            return async_route  # type: ignore[return-value]

        @functools.wraps(route)
        def sync_route(*args: Any, **kwargs: Any) -> Any:
            return redact_value(route(*args, **kwargs))

        return sync_route  # type: ignore[return-value]

    return wrap(func) if func is not None else wrap
