"""F08 T5: streaming from Python gives one-shot output for str, bytes, file objects and files."""

import io
import os
import warnings
from collections.abc import Iterator
from pathlib import Path

import pytest
import redacto

EMAIL = "jane@example.com"
KEY = "test-key-not-secret"
LINE = f"user {EMAIL} paid with 4111 1111 1111 1111 from 203.0.113.9 ü\n"
TEXT = LINE * 3000 + "-----BEGIN PRIVATE KEY-----\nFAKEFAKEFAKE\n-----END PRIVATE KEY-----\n" + LINE
PSEUDO = {"DEFAULT": {"type": "pseudonym"}}


def pieces(text: str, size: int) -> Iterator[str]:
    return (text[i : i + size] for i in range(0, len(text), size))


def test_str_chunks_of_any_size_equal_one_shot() -> None:
    want = redacto.redact(TEXT, operators=PSEUDO, key=KEY).text
    for size in (1, 3, 64, 100_000):
        got = "".join(redacto.redact_stream(pieces(TEXT, size), operators=PSEUDO, key=KEY))
        assert got == want, size


def test_bytes_and_file_objects_and_invalid_utf8() -> None:
    want = redacto.redact(TEXT).text
    data = TEXT.encode()
    out = b"".join(redacto.redact_stream(data[i : i + 7] for i in range(0, len(data), 7)))
    assert out == want.encode()
    assert "".join(redacto.redact_stream(io.StringIO(TEXT))) == want
    assert b"".join(redacto.redact_stream(io.BytesIO(data))) == want.encode()
    assert (
        b"".join(redacto.redact_stream([b"a\xff ", EMAIL.encode()]))
        == "a� <EMAIL_ADDRESS>".encode()
    )
    lone = f"x\ud800 {EMAIL}"
    assert "".join(redacto.redact_stream([lone[:2], lone[2:]])) == redacto.redact(lone).text


def test_redact_file_paths_and_objects(tmp_path: Path) -> None:
    src = tmp_path / "in.log"
    src.write_text(TEXT, encoding="utf-8", newline="\n")
    dst = tmp_path / "out.log"
    written = redacto.redact_file(src, dst)
    want = redacto.redact(TEXT).text
    assert dst.read_text(encoding="utf-8") == want and written == len(want.encode())
    assert not list(tmp_path.glob(".*partial"))
    text_out = io.StringIO()
    redacto.redact_file(io.BytesIO(TEXT.encode()), text_out)
    assert text_out.getvalue() == want
    assert redacto.redact_file(src, os.devnull) == written  # devices are written directly
    with pytest.raises(FileNotFoundError):
        redacto.redact_file(tmp_path / "missing", tmp_path / "never")
    assert not (tmp_path / "never").exists()


def test_failure_mid_file_leaves_no_partial_output(tmp_path: Path) -> None:
    class Broken(io.BytesIO):
        def read(self, n: int | None = -1) -> bytes:
            raise OSError("disk gone")

    with pytest.raises(OSError, match="disk gone"):
        redacto.redact_file(Broken(), tmp_path / "out.log")
    assert list(tmp_path.iterdir()) == []


def test_line_mode_and_sessions_shared_with_one_shot() -> None:
    single = LINE * 500
    want = redacto.redact(single).text
    assert "".join(redacto.redact_stream(pieces(single, 5), line_mode=True)) == want
    session = redacto.Redactor(key=KEY).session()
    first = redacto.redact(f"from {EMAIL}", operators=PSEUDO, session=session).text
    streamed = "".join(redacto.redact_stream([f"to {EMAIL}"], operators=PSEUDO, session=session))
    assert first.split()[1] == streamed.split()[1]


def test_custom_rules_stream_and_default_tail_covers_them() -> None:
    config = {
        "rules": [{"name": "blob", "entity": "BLOB", "pattern": "[A-Z]{20,}", "max_length": 4096}]
    }
    redactor = redacto.Redactor(config)
    assert redactor.max_match >= 16 * 1024
    text = ("Q" * 3000 + " ok\n") * 50
    assert "".join(redactor.redact_stream(pieces(text, 11))) == redactor.redact(text).text


def test_errors_surface_at_the_call() -> None:
    with pytest.raises(TypeError, match="redact\\(\\)"):
        redacto.redact_stream(TEXT)
    with pytest.raises(ValueError):
        redacto.redact_stream([TEXT], operators={"DEFAULT": {"type": "scramble"}})
    with pytest.raises(ValueError):
        redacto.redact_stream([TEXT], key=KEY, session=redacto.Session(KEY))
    with pytest.raises(ValueError):
        redacto.redact_stream([TEXT], entities=["NOT_AN_ENTITY"])
    with pytest.raises(ValueError):
        redacto.redact_stream([TEXT], max_match=0)
    with pytest.warns(redacto.NoKeyWarning):
        redacto.redact_stream([TEXT], operators=PSEUDO)
    with pytest.raises(TypeError, match="all str or all bytes"):
        list(redacto.redact_stream(["a", b"b"]))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="str or bytes"):
        list(redacto.redact_stream([1, 2]))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="not int"):
        redacto.redact_stream(42)  # type: ignore[arg-type]

    class NotReady(io.RawIOBase):
        def read(self, n: int = -1) -> None:
            return None

    with pytest.raises(BlockingIOError):
        list(redacto.redact_stream(NotReady()))


def test_redact_file_through_a_symlink_replaces_the_target(tmp_path: Path) -> None:
    src = tmp_path / "in.log"
    src.write_text(LINE, encoding="utf-8", newline="\n")
    real = tmp_path / "real.log"
    real.write_text("old", encoding="utf-8", newline="\n")
    link = tmp_path / "link.log"
    link.symlink_to(real)
    redacto.redact_file(src, link)
    assert link.is_symlink() and real.read_text(encoding="utf-8") == redacto.redact(LINE).text
    assert not list(tmp_path.glob(".*partial"))


def test_streaming_holds_a_bounded_tail() -> None:
    from redacto import _core

    engine = _core.Engine()
    stream = engine.stream(_core.Session(KEY.encode()), batch=4096)
    for _ in range(2000):
        stream.feed(LINE.encode() * 10)
    stream.finish()
    assert stream.peak < engine.max_match() + 4096 + 2 * len(LINE.encode()) * 10 + 256
    with pytest.raises(ValueError, match="finished"):
        stream.feed(b"x")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert "Stream(" in repr(stream)
