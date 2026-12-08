"""Django integration: one `REDACTO` setting, request/response middleware, a logging filter and
system checks. Needs `pip install 'redacto[django]'`.

::

    INSTALLED_APPS = [..., "redacto.integrations.django"]
    MIDDLEWARE = [..., "redacto.integrations.django.RedactoMiddleware"]
    REDACTO = {
        "OPERATORS": {"DEFAULT": {"type": "pseudonym"}},
        "KEY_ENV": "REDACTO_KEY",            # the key lives in the environment, never in settings
        "RULES": [{"path": "/api/support/*", "methods": ["POST"], "response": False}],
        "UNMASK_PERMISSION": "rest_framework.permissions.IsAdminUser",   # DRF: who sees raw values
    }
    LOGGING = {..., "filters": {"pii": {"()": "redacto.integrations.django.RedactingFilter"}}}

Settings keys: `CONFIG` (path to a YAML/JSON config, or a mapping), `OPERATORS`, `KEY_ENV`,
`ALLOW_PROCESS_KEY` (development only: accept a random per-process key), `RULES` (dicts or
`Rule`s; default every route), `EXCLUDE` (path globs), `MAX_BODY` (bytes, default 10 MiB) and
`UNMASK_PERMISSION` (a DRF permission class, a callable taking the request, or a dotted path).

Keyed operators (pseudonym, hash, synthetic) need a key in production: each worker process
would otherwise make different pseudonyms. `manage.py check` reports it, and the redactor refuses
to start without one unless `ALLOW_PROCESS_KEY` is set.
"""

import io
import logging
import os
import re
import threading
import warnings
from collections.abc import AsyncIterator, Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from redacto._optional import require
from redacto._redactor import Redactor
from redacto._session import NoKeyWarning, Session, _key_for_process
from redacto._web import (
    _JSON,
    LineStreamer,
    Operators,
    Rule,
    Scrub,
    _encode,
    _kind,
    _lines_scrub,
    _whole_scrub,
    pick_rule,
)
from redacto.integrations.logging import RedactingFilter as _BaseFilter

django = require("django", "django")

from asgiref.sync import iscoroutinefunction, markcoroutinefunction  # noqa: E402
from django.conf import settings  # noqa: E402
from django.core.exceptions import ImproperlyConfigured  # noqa: E402
from django.core.signals import setting_changed  # noqa: E402
from django.http import HttpRequest, HttpResponseBase, JsonResponse  # noqa: E402
from django.utils.module_loading import import_string  # noqa: E402

__all__ = ["RedactingFilter", "RedactoMiddleware", "Rule", "get_redactor", "request_session"]

_MiB = 1024 * 1024
SETTINGS_KEYS = (
    "CONFIG",
    "OPERATORS",
    "KEY_ENV",
    "ALLOW_PROCESS_KEY",
    "RULES",
    "EXCLUDE",
    "MAX_BODY",
    "UNMASK_PERMISSION",
)
_SESSION_ATTR = "redacto_session"


class SettingsError(ImproperlyConfigured):  # type: ignore[misc]
    """A mistake in `REDACTO`; `check_id` is the system check that reports it."""

    def __init__(self, message: str, check_id: str = "redacto.E003") -> None:
        super().__init__(message)
        self.check_id = check_id


@dataclass(frozen=True)
class State:
    """Everything the `REDACTO` setting decides, built once (and again when settings change)."""

    redactor: Redactor
    operators: dict[str, Mapping[str, Any]] | None
    rules: tuple[Rule, ...]
    exclude: tuple[str, ...]
    max_body: int
    unmask: Any
    keyed: bool  # the redactor has a key (from KEY_ENV, or per process when allowed)
    process_key: bool  # keyed operators running on a per-process key (development only)


_NO_KEY = (
    "REDACTO uses keyed operators (pseudonym, hash or synthetic) but has no key: set "
    "REDACTO['KEY_ENV'] to the name of an environment variable holding a secret, or set "
    "ALLOW_PROCESS_KEY for development (pseudonyms then differ per process)"
)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def _user_settings() -> Mapping[str, Any]:
    value = getattr(settings, "REDACTO", None) or {}
    if not isinstance(value, Mapping):
        raise SettingsError("REDACTO must be a dict")
    unknown = sorted(set(value) - set(SETTINGS_KEYS))
    if unknown:
        raise SettingsError(
            f"REDACTO has unknown keys {unknown}; known: {', '.join(SETTINGS_KEYS)}"
        )
    return value


def _rules(value: Any) -> tuple[Rule, ...]:
    if value is None:
        return (Rule(),)
    if isinstance(value, str | Mapping):
        raise SettingsError("REDACTO['RULES'] must be a list of rules")
    out = []
    for i, item in enumerate(value):
        if isinstance(item, Rule):
            out.append(item)
        elif isinstance(item, Mapping):
            try:
                out.append(Rule(**item))
            except (TypeError, ValueError) as e:
                raise SettingsError(f"REDACTO['RULES'][{i}]: {e}") from None
        else:
            raise SettingsError(f"REDACTO['RULES'][{i}] must be a dict or a Rule")
    return tuple(out)


def _operators(value: Any, where: str) -> dict[str, Mapping[str, Any]] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping) or not all(isinstance(v, Mapping) for v in value.values()):
        raise SettingsError(f"{where} must map entity names to operator dicts")
    return {str(k): dict(v) for k, v in value.items()}


def _build(conf: Mapping[str, Any]) -> State:
    """Build the state, or raise SettingsError naming the mistake (never showing the key)."""
    key_env = conf.get("KEY_ENV")
    key: bytes | str | None = os.environ.get(key_env) if key_env else None
    if key_env and not key:
        shown = repr(key_env) if _ENV_NAME.fullmatch(str(key_env)) else "a variable"
        raise SettingsError(
            f"REDACTO['KEY_ENV'] names {shown}, but that environment variable is unset or empty "
            "(KEY_ENV holds the variable's name, not the key)",
            "redacto.E001",
        )
    config = conf.get("CONFIG")
    allow = bool(conf.get("ALLOW_PROCESS_KEY"))
    if key is None and allow:
        key = _key_for_process()  # every keyed operator, wherever set, then has a key
    try:
        redactor = (
            Redactor.from_config(config, key=key) if config is not None else Redactor(key=key)
        )
    except (ValueError, TypeError, OSError, ImportError) as e:
        raise SettingsError(f"REDACTO['CONFIG']: {e}") from None
    ops = _operators(conf.get("OPERATORS"), "REDACTO['OPERATORS']")
    rules = _rules(conf.get("RULES"))
    op_sets = [ops, *(r.operators for r in rules)]
    needs_key = any(redactor._needs_key(o) for o in op_sets)
    if needs_key and key is None:
        raise SettingsError(_NO_KEY, "redacto.E002")
    for where, o in [
        ("OPERATORS", ops),
        *((f"RULES[{i}]", r.operators) for i, r in enumerate(rules)),
    ]:
        if o is not None:
            try:
                redactor.redact("x", operators=o)  # bad operator names or types fail here
            except (ValueError, TypeError) as e:
                raise SettingsError(f"REDACTO['{where}'] operators: {e}") from None
    exclude = conf.get("EXCLUDE") or ()
    if isinstance(exclude, str):
        raise SettingsError("REDACTO['EXCLUDE'] must be a list of path globs")
    max_body = conf.get("MAX_BODY", 10 * _MiB)
    if not isinstance(max_body, int) or max_body < 1:
        raise SettingsError("REDACTO['MAX_BODY'] must be a positive number of bytes")
    unmask = conf.get("UNMASK_PERMISSION")
    if isinstance(unmask, str):
        try:
            unmask = import_string(unmask)
        except ImportError as e:
            raise SettingsError(f"REDACTO['UNMASK_PERMISSION']: {e}") from None
    if unmask is not None and not callable(unmask):
        raise SettingsError("REDACTO['UNMASK_PERMISSION'] must be a permission class or callable")
    return State(
        redactor,
        ops,
        rules,
        tuple(exclude),
        max_body,
        unmask,
        keyed=key is not None,
        process_key=allow and needs_key and not conf.get("KEY_ENV"),
    )


def _warn_process_key() -> None:
    warnings.warn(
        "REDACTO runs keyed operators on a per-process key (ALLOW_PROCESS_KEY): "
        "pseudonyms differ between worker processes and restarts",
        NoKeyWarning,
        stacklevel=4,
    )


_state: State | None = None
_lock = threading.Lock()


def get_state() -> State:
    """The shared state for the current settings (built on first use, thread-safe)."""
    global _state
    state = _state
    if state is None:
        built = False
        with _lock:
            if _state is None:
                _state = _build(_user_settings())
                built = True
            state = _state
        if built and state.process_key:
            _warn_process_key()  # outside the lock: a captured warning may log, and come back
    return state


def get_redactor() -> Redactor:
    """The redactor the `REDACTO` setting describes, shared by everything in this process."""
    return get_state().redactor


def _reset(*, setting: str, **_: Any) -> None:
    global _state
    if setting == "REDACTO":
        with _lock:
            _state = None


setting_changed.connect(_reset, dispatch_uid="redacto-settings")


def request_session(request: Any) -> Session:
    """The request's session (one per request, so surrogates agree across a response). Works
    with Django and DRF requests, with or without the middleware."""
    raw = getattr(request, "_request", request)
    session = getattr(raw, _SESSION_ATTR, None)
    if session is None:
        session = get_redactor().session()
        setattr(raw, _SESSION_ATTR, session)
    return session


def scrubber(request: Any, operators: Operators | None = None) -> Scrub:
    """`text -> redacted text` for this request (its session; `operators` or the setting's)."""
    state = get_state()
    ops = operators if operators is not None else state.operators
    session = request_session(request) if request is not None else state.redactor.session()
    return lambda text: state.redactor.redact(text, operators=ops, session=session).text


# --- middleware ------------------------------------------------------------------------------


def _refuse(status: int, detail: str) -> JsonResponse:
    return JsonResponse({"detail": detail}, status=status)


class RedactoMiddleware:
    """Redacts request and response bodies on the routes `REDACTO['RULES']` pick (sync and async).

    Requests: JSON (all strings or `fields`), text, and bodies without a Content-Type are read up
    to `MAX_BODY` (bigger: 413; compressed: 415), redacted and handed on with a new length. Other
    types (forms, uploads) are untouched. Responses: JSON and text are redacted whole; streaming
    responses (text, NDJSON, server-sent events) line by line. Compressed responses are left
    alone: put `GZipMiddleware` before this one in `MIDDLEWARE` so it runs after it.
    """

    sync_capable = True
    async_capable = True

    def __init__(self, get_response: Callable[[HttpRequest], Any]) -> None:
        self.get_response = get_response
        self.is_async = iscoroutinefunction(get_response)
        if self.is_async:
            markcoroutinefunction(self)
        self._warned = False

    def __repr__(self) -> str:
        return "RedactoMiddleware()"

    def __call__(self, request: HttpRequest) -> Any:
        if self.is_async:
            return self._acall(request)
        rule, scrub, refused = self._before(request)
        if refused is not None:
            return refused
        return self._after(request, rule, scrub, self.get_response(request))

    async def _acall(self, request: HttpRequest) -> HttpResponseBase:
        rule, scrub, refused = self._before(request)
        if refused is not None:
            return refused
        return self._after(request, rule, scrub, await self.get_response(request))

    def _before(self, request: HttpRequest) -> tuple[Rule | None, Scrub, HttpResponseBase | None]:
        state = get_state()
        rule = pick_rule(state.rules, state.exclude, request.path_info, request.method or "GET")
        if rule is None:
            return None, str, None
        scrub = scrubber(request, rule.operators)
        if rule.request:
            refused = self._request(request, rule, scrub, state.max_body)
            if refused is not None:
                return None, scrub, refused
        return rule, scrub, None

    def _request(
        self, request: HttpRequest, rule: Rule, scrub: Scrub, max_body: int
    ) -> HttpResponseBase | None:
        meta = request.META
        content_type = meta.get("CONTENT_TYPE") or ""
        kind, charset = _kind(content_type) if content_type else (_JSON, "utf-8")
        if kind is None:
            return None
        encoding = (meta.get("HTTP_CONTENT_ENCODING") or "").strip().lower()
        if encoding and encoding != "identity":
            return _refuse(415, "Compressed request bodies cannot be redacted")
        django_cap = getattr(settings, "DATA_UPLOAD_MAX_MEMORY_SIZE", None)
        if django_cap is not None:
            max_body = min(max_body, django_cap)  # Django's own limit still applies
        declared = str(meta.get("CONTENT_LENGTH") or "").strip()
        if declared.isdigit() and int(declared) > max_body:
            return _refuse(413, "Request body too large")
        if (not content_type and declared in ("", "0")) or getattr(
            request, "_stream", None
        ) is None:
            return None  # no body to read
        raw = request.read(max_body + 1)
        if len(raw) > max_body:
            return _refuse(413, "Request body too large")
        body = raw
        if raw:
            untyped_binary = False
            if not content_type:
                try:
                    raw.decode("utf-8")
                except UnicodeDecodeError:  # untyped binary upload: not text, leave it
                    untyped_binary = True
            if not untyped_binary:
                body = _encode(_whole_scrub(scrub, rule._paths, kind), charset)(raw)
        # Hand the view the new body as if it had never been read.
        request._body = body
        request._stream = io.BytesIO(body)
        request._read_started = False
        meta["CONTENT_LENGTH"] = str(len(body))
        return None

    def _after(
        self, request: HttpRequest, rule: Rule | None, scrub: Scrub, response: HttpResponseBase
    ) -> HttpResponseBase:
        if rule is None or not rule.response or request.method == "HEAD":
            return response
        status = response.status_code
        kind, charset = _kind(response.get("Content-Type"))
        if kind is None or status in (204, 304) or status < 200:
            return response
        encoding = (response.get("Content-Encoding") or "").strip().lower()
        if encoding and encoding != "identity":
            if not self._warned:
                self._warned = True
                warnings.warn(
                    "RedactoMiddleware left a compressed response alone; list GZipMiddleware "
                    "before RedactoMiddleware so compression happens after redaction",
                    RuntimeWarning,
                    stacklevel=2,
                )
            return response
        if getattr(response, "streaming", False):
            self._stream(response, kind, charset, scrub, rule)
            return response
        content: bytes = response.content
        if content:
            new = _encode(_whole_scrub(scrub, rule._paths, kind), charset)(content)
            response.content = new
            if response.has_header("Content-Length"):
                response["Content-Length"] = str(len(new))
        return response

    def _stream(self, response: Any, kind: str, charset: str, scrub: Scrub, rule: Rule) -> None:
        # Streamed JSON cannot be parsed whole: it is redacted as text, piece by piece.
        lines = scrub if kind == _JSON else _lines_scrub(scrub, rule._paths, kind)
        streamer = LineStreamer(_encode(lines, charset), get_state().max_body)
        if response.has_header("Content-Length"):
            del response["Content-Length"]
        if getattr(response, "is_async", False):
            response.streaming_content = _aredact(response.streaming_content, streamer)
        else:
            response.streaming_content = _redact_iter(response.streaming_content, streamer)


def _bytes(chunk: Any) -> bytes:
    return chunk if isinstance(chunk, bytes) else str(chunk).encode("utf-8")


def _redact_iter(chunks: Iterable[Any], streamer: LineStreamer) -> Iterator[bytes]:
    for chunk in chunks:
        out = streamer.feed(_bytes(chunk))
        if out:
            yield out
    rest = streamer.close()
    if rest:
        yield rest


async def _aredact(chunks: AsyncIterator[Any], streamer: LineStreamer) -> AsyncIterator[bytes]:
    async for chunk in chunks:
        out = streamer.feed(_bytes(chunk))
        if out:
            yield out
    rest = streamer.close()
    if rest:
        yield rest


# --- logging ---------------------------------------------------------------------------------


class RedactingFilter(_BaseFilter):
    """The logging filter, using the `REDACTO` setting's redactor, key and operators. Name it in
    `LOGGING["filters"]`; it is built on its first record, so a mistake in `REDACTO` shows up in
    `manage.py check` rather than while logging is configured (records are withheld until fixed).
    """

    def __init__(
        self, name: str = "", *, fields: Iterable[str] = (), exceptions: bool = True
    ) -> None:
        logging.Filter.__init__(self, name)
        self._fields = tuple(fields)
        self._exceptions = exceptions
        self._active = threading.local()
        self._ready = False
        self._ready_lock = threading.RLock()

    def __repr__(self) -> str:
        return f"RedactingFilter(django, fields={list(self._fields)!r})"

    def _prepare(self) -> None:
        with self._ready_lock:
            if not self._ready:
                state = get_state()
                self._redactor = state.redactor
                self._operators = state.operators
                self._key = None  # the shared redactor carries the key
                self._ready = True

    def filter(self, record: logging.LogRecord) -> bool:
        if not self._ready:
            if getattr(self._active, "on", False):
                return True  # logged while this filter is being set up: never re-enter
            self._active.on = True
            try:
                self._prepare()
            except Exception:  # noqa: BLE001 - logging must never break the program
                self._withhold(record)
                return True
            finally:
                self._active.on = False
        return super().filter(record)
