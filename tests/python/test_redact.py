"""F03: operators, deterministic pseudonyms, synthetic values, sessions and key secrecy."""

import subprocess
import sys
import warnings

import pytest
import redacto
from synthetic_guard import is_synthetic

KEY = "FAKE-test-key"
TEXT = "mail Jane@Example.com, call +1 212-555-0123, card 4111 1111 1111 1111"
PSEUDO = {"DEFAULT": {"type": "pseudonym"}}


def tokens(text: str, key: str = KEY) -> list[str]:
    return [i.text for i in redacto.redact(text, operators=PSEUDO, key=key).items]


def test_same_key_same_tokens_across_calls_and_sessions() -> None:
    assert tokens(TEXT) == tokens(TEXT)
    s1, s2 = redacto.Session(KEY), redacto.Session(KEY)
    a = redacto.redact(TEXT, operators=PSEUDO, session=s1).text
    b = redacto.redact(TEXT, operators=PSEUDO, session=s2).text
    assert a == b


def test_same_key_same_tokens_across_processes() -> None:
    code = f"import redacto;print(redacto.redact({TEXT!r}, operators={PSEUDO!r}, key={KEY!r}).text)"
    runs = {
        subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, check=True
        ).stdout
        for _ in range(2)
    }
    assert runs == {redacto.redact(TEXT, operators=PSEUDO, key=KEY).text + "\n"}


def test_different_keys_differ_and_variants_merge() -> None:
    assert tokens(TEXT, "FAKE-key-a") != tokens(TEXT, "FAKE-key-b")
    [a, b] = tokens("Alice@Example.com and alice@example.com")
    assert a == b


def test_synthetic_values_redetect_and_stay_synthetic() -> None:
    text = (
        "Jane@Example.com +1 (212) 555-0123 4111 1111 1111 1111 "
        "GB82 WEST 1234 5698 7654 32 203.0.113.9 2001:db8::1 +44 20 7946 0958"
    )
    # Ten-digit numbers after a `+` (Norway, Denmark, Singapore shapes) must not become NANP fakes.
    text += "".join(f" +{cc} {2212 + i} {3456 + i}" for i, cc in enumerate(("47", "45", "65")))
    r = redacto.redact(text, operators={"DEFAULT": {"type": "synthetic"}}, key=KEY)
    assert len(r.items) == 10, r.items
    # No reserved range for those countries: they fall back to the pseudonym token.
    tokens = [i for i in r.items if i.text.startswith("<PHONE_NUMBER_")]
    assert len(tokens) == 3, r.items
    for item in r.items:
        if item in tokens:
            continue
        assert is_synthetic(item.entity_type, item.text), item
        found = redacto.analyze(item.text)
        assert [f.entity_type for f in found] == [item.entity_type], item


def test_synthetic_ssn_is_never_issued_area_666() -> None:
    r = redacto.redact("SSN 987-65-4320", operators={"DEFAULT": {"type": "synthetic"}}, key=KEY)
    assert r.items[0].text.startswith("666-")


def test_short_tokens_never_collide_within_a_session() -> None:
    session = redacto.Session(KEY, hash_length=4)
    seen: dict[str, str] = {}
    for i in range(1500):
        value = f"user{i}@example.com"
        [item] = redacto.redact(value, operators=PSEUDO, session=session).items
        assert seen.setdefault(item.text, value) == value
    assert any(len(t) > len("<EMAIL_ADDRESS_>") + 4 for t in seen)


def test_key_never_shown() -> None:
    secret = "FAKE-very-secret-key-123"
    session = redacto.Session(secret)
    r = redacto.redact(TEXT, operators=PSEUDO, session=session)
    assert secret not in repr(session) and secret not in repr(r)
    with pytest.raises(ValueError) as info:
        redacto.Session(secret, hash_length=2)
    assert secret not in str(info.value)


def test_no_key_warns_for_keyed_operators_only() -> None:
    with pytest.warns(redacto.NoKeyWarning):
        redacto.redact(TEXT, operators=PSEUDO)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        redacto.redact(TEXT)


def test_bad_operators_and_arguments_raise() -> None:
    with pytest.raises(ValueError, match="scramble"):
        redacto.redact(TEXT, operators={"EMAIL_ADDRESS": {"type": "scramble"}})
    with pytest.raises(ValueError, match="chars"):
        redacto.redact(TEXT, operators={"DEFAULT": {"type": "mask", "chars": 3}})
    with pytest.raises(ValueError, match="CREDIT_CARDS"):
        redacto.redact(
            TEXT, operators={"DEFAULT": {"type": "keep"}, "CREDIT_CARDS": {"type": "redact"}}
        )
    with pytest.raises(ValueError, match="either key or session"):
        redacto.redact(TEXT, key=KEY, session=redacto.Session(KEY))


def test_default_is_presidio_style_replace() -> None:
    assert redacto.redact("jane@example.com").text == "<EMAIL_ADDRESS>"


def test_hash_and_synthetic_never_share_hex_with_the_pseudonym() -> None:
    value = "jane@example.com"
    token = redacto.redact(value, operators={"DEFAULT": {"type": "pseudonym"}}, key=KEY).text
    hexed = token.removeprefix("<EMAIL_ADDRESS_").removesuffix(">").lower()
    hashed = redacto.redact(value, operators={"DEFAULT": {"type": "hash"}}, key=KEY).text
    fake = redacto.redact(value, operators={"DEFAULT": {"type": "synthetic"}}, key=KEY).text
    assert len(hexed) == 8
    assert not hashed.startswith(hexed)
    assert hexed not in fake
