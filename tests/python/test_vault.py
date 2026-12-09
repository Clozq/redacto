"""F09: restore and the encrypted vault through the Python API (all values synthetic)."""

import io
import logging

import pytest
import redacto

KEY = "FAKE-session-key-not-secret"
VAULT_KEY = b"FAKE-vault-key-for-tests"
EMAIL = "jane@example.com"
CARD = "4111 1111 1111 1111"
PSEUDO = {"DEFAULT": {"type": "pseudonym"}}


def tokens(session: redacto.Session) -> tuple[str, str]:
    out = redacto.redact(f"{EMAIL} paid with {CARD}", operators=PSEUDO, session=session).text
    email, _, _, card = out.split(" ", 3)
    return email, card


def test_restore_text_streams_and_files() -> None:
    session = redacto.Session(KEY)
    email, card = tokens(session)
    reply = f"Sure, {email} — your card {card} is set. Ünï {email}\n" * 50
    want = f"Sure, {EMAIL} — your card {CARD} is set. Ünï {EMAIL}\n" * 50
    assert session.restore(reply) == want
    for size in (1, 2, 7, 31, 4096):
        pieces = [reply[i : i + size] for i in range(0, len(reply), size)]
        assert "".join(session.restore_stream(pieces)) == want
    raw = reply.encode()
    for cut in range(1, 80):
        assert b"".join(session.restore_stream([raw[:cut], raw[cut:]])) == want.encode()
    assert "".join(session.restore_stream(io.StringIO(reply))) == want
    assert b"".join(session.restore_stream(io.BytesIO(raw))) == want.encode()
    with pytest.raises(TypeError, match="restore\\(\\)"):
        session.restore_stream(reply)
    with pytest.raises(TypeError):
        session.restore(b"bytes")  # type: ignore[arg-type]


def test_bad_blobs_raise_vault_error_and_add_nothing() -> None:
    session = redacto.Session(KEY)
    email, _ = tokens(session)
    blob = session.export_vault(VAULT_KEY)
    flipped = blob[:-1] + bytes([blob[-1] ^ 1])
    fresh = redacto.Session(KEY)
    for bad, key in [
        (blob, b"FAKE-wrong-key-for-tests"),
        (flipped, VAULT_KEY),
        (blob[: len(blob) // 2], VAULT_KEY),
        (b"just some bytes, not a vault", VAULT_KEY),
    ]:
        with pytest.raises(redacto.VaultError, match="could not be opened"):
            fresh.import_vault(bad, key)
        assert fresh.vault_size == 0 and fresh.restore(email) == email
    with pytest.raises(redacto.VaultError, match="16 bytes"):
        session.export_vault("short")
    assert issubclass(redacto.VaultError, ValueError)
    assert fresh.import_vault(blob, VAULT_KEY) == session.vault_size == 2
    assert fresh.restore(email) == EMAIL
    assert blob != session.export_vault(VAULT_KEY)  # a fresh nonce each time


def test_forget_and_ttl() -> None:
    session = redacto.Session(KEY)
    email, _ = tokens(session)
    session.forget()
    assert session.vault_size == 0 and session.restore(email) == email
    assert tokens(session)[0] == email  # pseudonyms come from the key, not the vault
    timed = redacto.Session(KEY, ttl=60)
    email, _ = tokens(timed)
    timed._native.backdate(59)
    assert timed.restore(email) == EMAIL
    timed._native.backdate(2)
    assert timed.vault_size == 0 and timed.restore(email) == email
    with pytest.raises(ValueError, match="ttl"):
        redacto.Session(KEY, ttl=0)
    with pytest.raises(ValueError, match="ttl"):
        redacto.Session(KEY, ttl=1e300)


def test_no_value_or_key_in_repr_errors_or_logs(caplog: pytest.LogCaptureFixture) -> None:
    session = redacto.Session(KEY)
    tokens(session)
    stream = session.restore_stream(["x"])
    wrong = b"FAKE-wrong-" + b"key-for-tests"  # so a logged traceback line shows no key
    log = logging.getLogger("redacto.test")
    with caplog.at_level(logging.DEBUG, logger="redacto.test"):
        log.info("session %r stream %r", session, stream)
        for bad in (b"\x00" * 64, session.export_vault(VAULT_KEY)):
            try:
                redacto.Session(KEY).import_vault(bad, wrong)
            except redacto.VaultError:
                log.exception("import failed")
    text = caplog.text + repr(session)
    assert "import failed" in text and "2 surrogates" in text
    for secret in (EMAIL, CARD, "4111", KEY, VAULT_KEY.decode(), wrong.decode()):
        assert secret not in text, secret


def test_readme_restore_example_runs(root: object) -> None:
    from pathlib import Path

    readme = (Path(str(root)) / "README.md").read_text(encoding="utf-8")
    section = readme.split("## Restore and the vault", 1)[1]
    code = section.split("```python\n", 1)[1].split("```", 1)[0]
    exec(compile(code, "README.md", "exec"), {})
