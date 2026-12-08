"""F05 T2: the logging filter scrubs messages, args, extra fields and exceptions."""

import io
import logging
import logging.config
from collections.abc import Iterator

import pytest
import redacto
from redacto.integrations.logging import RedactingFilter

EMAIL = "jane@example.com"


@pytest.fixture
def capture() -> Iterator[tuple[logging.Logger, io.StringIO]]:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s|%(user)s"))
    handler.addFilter(RedactingFilter(fields=["user"]))
    logger = logging.getLogger("redacto-test")
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    yield logger, stream
    logger.handlers = []


def test_percent_args_and_f_strings_are_both_scrubbed(
    capture: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = capture
    logger.info("user %s signed in", EMAIL, extra={"user": EMAIL})
    logger.info(f"user {EMAIL} signed in", extra={"user": {"mail": [EMAIL]}})
    lines = stream.getvalue().splitlines()
    assert lines == [
        "user <EMAIL_ADDRESS> signed in|<EMAIL_ADDRESS>",
        "user <EMAIL_ADDRESS> signed in|{'mail': ['<EMAIL_ADDRESS>']}",
    ]
    assert EMAIL not in stream.getvalue()


def test_exception_text_is_scrubbed(capture: tuple[logging.Logger, io.StringIO]) -> None:
    logger, stream = capture
    try:
        raise ValueError(f"no account for {EMAIL}")
    except ValueError:
        logger.exception("lookup failed", extra={"user": "-"})
    out = stream.getvalue()
    assert "ValueError: no account for <EMAIL_ADDRESS>" in out
    assert EMAIL not in out


def test_broken_format_strings_never_raise_or_leak() -> None:
    record = logging.LogRecord("app", logging.INFO, __file__, 1, "n=%d", (EMAIL,), None)
    assert RedactingFilter().filter(record)
    assert record.getMessage() == "n=%d <EMAIL_ADDRESS>"


def test_dict_config_with_key_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDACTO_TEST_KEY", "FAKE-logging-key")
    stream = io.StringIO()
    logging.config.dictConfig(
        {
            "version": 1,
            "filters": {
                "pii": {
                    "()": "redacto.integrations.logging.RedactingFilter",
                    "operators": {"DEFAULT": {"type": "pseudonym"}},
                    "key_env": "REDACTO_TEST_KEY",
                }
            },
            "handlers": {
                "mem": {"class": "logging.StreamHandler", "stream": stream, "filters": ["pii"]}
            },
            "loggers": {"redacto-dict": {"handlers": ["mem"], "level": "INFO"}},
        }
    )
    logging.getLogger("redacto-dict").info("mail %s", EMAIL)
    expected = redacto.redact(
        EMAIL, operators={"DEFAULT": {"type": "pseudonym"}}, key="FAKE-logging-key"
    ).text
    assert stream.getvalue().strip() == f"mail {expected}"
    monkeypatch.delenv("REDACTO_TEST_KEY")
    with pytest.raises(ValueError, match="REDACTO_TEST_KEY"):
        RedactingFilter(key_env="REDACTO_TEST_KEY")


def test_custom_config_and_repr_hide_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDACTO_TEST_KEY", "FAKE-logging-key")
    rules = {"rules": [{"name": "c", "entity": "CUSTOMER_ID", "pattern": r"CUST-\d{6}"}]}
    f = RedactingFilter(config=rules, key_env="REDACTO_TEST_KEY")
    record = logging.LogRecord("app", logging.INFO, __file__, 1, "id CUST-123456", (), None)
    f.filter(record)
    assert record.getMessage() == "id <CUSTOMER_ID>"
    assert "FAKE" not in repr(f)


def _record(msg: str, args: tuple[object, ...] = (), **extra: object) -> logging.LogRecord:
    record = logging.LogRecord("app", logging.INFO, __file__, 1, msg, args, None)
    for name, value in extra.items():
        setattr(record, name, value)
    return record


def test_a_failure_withholds_everything_not_yet_scrubbed(monkeypatch: pytest.MonkeyPatch) -> None:
    f = RedactingFilter(fields=["user"])
    try:
        raise ValueError(f"no account for {EMAIL}")
    except ValueError:
        import sys

        record = logging.LogRecord(
            "app", logging.ERROR, __file__, 1, "for %s", (EMAIL,), sys.exc_info()
        )
    record.__dict__["user"] = EMAIL
    record.stack_info = f"stack with {EMAIL}"
    monkeypatch.setattr(f, "_scrub", lambda text: (_ for _ in ()).throw(RuntimeError("boom")))
    assert f.filter(record)
    rendered = logging.Formatter("%(message)s|%(user)s").format(record)
    assert EMAIL not in rendered and EMAIL not in str(record.__dict__)
    assert "withheld" in rendered


def test_exc_info_is_dropped_so_no_formatter_can_render_it_raw() -> None:
    class Raw(logging.Formatter):
        def format(self, record: logging.LogRecord) -> str:
            raw = self.formatException(record.exc_info) if record.exc_info else ""
            return super().format(record) + raw

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(Raw("%(message)s"))
    handler.addFilter(RedactingFilter())
    logger = logging.getLogger("redacto-raw")
    logger.handlers, logger.propagate = [handler], False
    try:
        raise ValueError(f"no account for {EMAIL}")
    except ValueError:
        logger.exception("failed")
    assert EMAIL not in stream.getvalue()
    assert "<EMAIL_ADDRESS>" in stream.getvalue()


def test_keyless_keyed_operators_warn_once_and_never_recurse() -> None:
    import warnings

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        f = RedactingFilter(operators={"DEFAULT": {"type": "pseudonym"}})
    assert [w.category for w in caught] == [redacto.NoKeyWarning]
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(f)
    root = logging.getLogger()
    saved = root.handlers[:]
    root.handlers = [handler]
    logging.captureWarnings(True)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("always")
            for _ in range(3):
                logging.getLogger("redacto-loop").warning("mail %s", EMAIL)
    finally:
        logging.captureWarnings(False)
        root.handlers = saved
    lines = stream.getvalue().splitlines()
    assert len(lines) == 3 and len(set(lines)) == 1  # one stable token, no warning flood
    assert lines[0].startswith("mail <EMAIL_ADDRESS_")


def test_two_handlers_redact_once_and_agree_and_odd_values_work() -> None:
    with pytest.warns(redacto.NoKeyWarning):
        f = RedactingFilter(operators={"DEFAULT": {"type": "synthetic"}}, fields=["user"])
    with pytest.warns(redacto.NoKeyWarning):
        g = RedactingFilter(operators={"DEFAULT": {"type": "synthetic"}}, fields=["user"])
    from collections import namedtuple

    Pair = namedtuple("Pair", "a b")
    record = _record("dict %(who)s", ({"who": EMAIL},), user={EMAIL: Pair(EMAIL, 1)})
    record.stack_info = f"stack {EMAIL}"
    assert f.filter(record) and g.filter(record)
    once = record.getMessage()
    user = record.__dict__["user"]
    assert EMAIL not in once and EMAIL not in str(user) and EMAIL not in record.stack_info
    assert once.startswith("dict user.")
