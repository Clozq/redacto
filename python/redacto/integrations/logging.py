"""`RedactingFilter`: scrub PII and secrets from log records before any handler writes them.

Attach it to handlers (filters on a logger do not see records propagated from child loggers)::

    import logging
    from redacto.integrations.logging import RedactingFilter

    handler = logging.StreamHandler()
    handler.addFilter(RedactingFilter())
    logging.basicConfig(handlers=[handler], level=logging.INFO)
    logging.getLogger("app").info("user %s signed in", "jane@example.com")
    # INFO:app:user <EMAIL_ADDRESS> signed in

Or from `logging.config.dictConfig`::

    "filters": {"pii": {"()": "redacto.integrations.logging.RedactingFilter",
                        "operators": {"DEFAULT": {"type": "pseudonym"}},
                        "key_env": "REDACTO_KEY", "fields": ["user", "payload"]}}

The key is read from the environment variable named by `key_env`; it never belongs in a logging
config. Exceptions are rendered, scrubbed into `exc_text`, and `exc_info` is removed, so no later
formatter can render the raw exception again. Standard library only: no extra to install.
"""

import logging
import os
import threading
import traceback
import warnings
from collections.abc import Iterable, Mapping
from typing import Any

from redacto._redactor import Redactor
from redacto._session import NoKeyWarning, _key_for_process

__all__ = ["RedactingFilter"]

_WITHHELD = "<withheld: redaction failed>"
_DONE = "_redacto_redacted"


class RedactingFilter(logging.Filter):
    """A `logging.Filter` that redacts the message, chosen `extra` fields, and exception and
    stack text of every record it sees. It never drops a record and never raises; if redaction
    fails, whatever was not yet scrubbed is withheld.

    - `redactor`: a `redacto.Redactor` to use (default: built-in detectors, or `config`).
    - `config`: path to a YAML/JSON config or a mapping (ignored when `redactor` is given).
    - `operators`: per-call operators, e.g. `{"DEFAULT": {"type": "pseudonym"}}`.
    - `key_env`: name of the environment variable holding the pseudonym key.
    - `fields`: names of `extra` attributes to scrub (strings, and strings inside dicts, lists and
      tuples, keys included).
    - `exceptions`: also scrub exception and stack text (default True).
    """

    def __init__(
        self,
        name: str = "",
        *,
        redactor: Redactor | None = None,
        config: str | os.PathLike[str] | Mapping[str, Any] | None = None,
        operators: Mapping[str, Mapping[str, Any]] | None = None,
        key_env: str | None = None,
        fields: Iterable[str] = (),
        exceptions: bool = True,
    ) -> None:
        super().__init__(name)
        key: bytes | str | None = os.environ.get(key_env) if key_env else None
        if key_env and not key:
            raise ValueError(f"environment variable {key_env!r} is not set or empty")
        if redactor is None:
            redactor = (
                Redactor.from_config(config, key=key) if config is not None else Redactor(key=key)
            )
        self._operators = dict(operators) if operators is not None else None
        # Settle the key once, here: a warning per record would flood logs, and with
        # logging.captureWarnings it would come straight back into this filter.
        if key is None and not redactor._has_key() and redactor._needs_key(self._operators):
            warnings.warn(
                "RedactingFilter has no key (set key_env): pseudonyms, hashes and synthetic "
                "values in logs are stable only within this process",
                NoKeyWarning,
                stacklevel=2,
            )
            key = _key_for_process()
        self._redactor = redactor
        self._key = key
        self._fields = tuple(fields)
        self._exceptions = exceptions
        self._active = threading.local()

    def __repr__(self) -> str:
        return f"RedactingFilter({self._redactor!r}, fields={list(self._fields)!r})"

    def _scrub(self, text: str) -> str:
        return self._redactor.redact(text, operators=self._operators, key=self._key).text

    def _scrub_value(self, value: Any, depth: int = 0) -> Any:
        if isinstance(value, str):
            return self._scrub(value)
        if depth >= 8:
            return _WITHHELD if isinstance(value, Mapping | list | tuple) else value
        if isinstance(value, Mapping):
            return {
                self._scrub_value(k, depth + 1): self._scrub_value(v, depth + 1)
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [self._scrub_value(v, depth + 1) for v in value]
        if isinstance(value, tuple):
            return tuple(self._scrub_value(v, depth + 1) for v in value)
        return value

    def _message(self, record: logging.LogRecord) -> str:
        try:
            return record.getMessage()
        except Exception:  # noqa: BLE001 - a broken format string must not lose the record
            args = record.args if isinstance(record.args, tuple) else (record.args,)
            return " ".join(str(part) for part in (record.msg, *args))

    def _withhold(self, record: logging.LogRecord) -> None:
        record.msg = f"<log message {_WITHHELD}>"
        record.args = ()
        for field in self._fields:
            if field in record.__dict__:
                setattr(record, field, _WITHHELD)
        if record.exc_info or record.exc_text:
            record.exc_text = f"<exception {_WITHHELD}>"
        record.exc_info = None
        record.stack_info = None

    def filter(self, record: logging.LogRecord) -> bool:
        if getattr(record, _DONE, False):
            return True  # already scrubbed by this or another RedactingFilter (second handler)
        if getattr(self._active, "on", False):
            return True  # logged from inside redaction on this thread: never re-enter
        self._active.on = True
        try:
            record.msg = self._scrub(self._message(record))
            record.args = ()
            for field in self._fields:
                if field in record.__dict__:
                    setattr(record, field, self._scrub_value(record.__dict__[field]))
            if self._exceptions:
                if record.exc_info and record.exc_info[0] is not None:
                    text = "".join(traceback.format_exception(*record.exc_info)).rstrip("\n")
                    record.exc_text = self._scrub(text)
                elif record.exc_text:
                    record.exc_text = self._scrub(record.exc_text)
                record.exc_info = None
                if record.stack_info:
                    record.stack_info = self._scrub(record.stack_info)
            setattr(record, _DONE, True)
        except Exception:  # noqa: BLE001 - logging must never break the program
            self._withhold(record)
            setattr(record, _DONE, True)
        finally:
            self._active.on = False
        return True
