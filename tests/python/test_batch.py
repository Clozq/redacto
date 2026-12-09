"""F10 T1: redact_batch equals a loop of redact calls with the same session (synthetic values)."""

import pytest
import redacto

KEY = "FAKE-batch-key-not-secret"
PSEUDO = {"DEFAULT": {"type": "pseudonym"}}
LINES = [
    "mail jane@example.com",
    "",
    "card 4111 1111 1111 1111 and ip 203.0.113.9",
    "nothing here",
    "Ünï +1 212-555-0123 jane@example.com",
]


def texts(n: int) -> list[str]:
    return [f"{LINES[i % len(LINES)]} #{i}" for i in range(n)]


def test_batch_equals_loop_with_one_session() -> None:
    batch = texts(2000)
    loop_session = redacto.Session(KEY)
    want = [redacto.redact(t, operators=PSEUDO, session=loop_session) for t in batch]
    for threads in (None, 1, 4, 32):
        got = redacto.redact_batch(
            batch, operators=PSEUDO, session=redacto.Session(KEY), threads=threads
        )
        assert got == want, threads
    assert redacto.redact_batch([]) == []
    assert redacto.Redactor().redact_batch(t for t in batch[:3]) == [
        redacto.redact(t) for t in batch[:3]
    ]


def test_batch_extra_spans_and_errors() -> None:
    names = ["Zed Quill called", "nobody", "Ada Quill here"]
    spans = [[("PERSON", 0, 9, 0.9)], None, [{"entity_type": "PERSON", "start": 0, "end": 9}]]
    out = redacto.redact_batch(names, extra_spans=spans)
    assert [r.text for r in out] == ["<PERSON> called", "nobody", "<PERSON> here"]
    with pytest.raises(ValueError, match="texts\\[1\\]: extra_spans\\[0\\]"):
        redacto.redact_batch(names, extra_spans=[None, [("PERSON", -1, 2)], None])
    with pytest.raises(ValueError, match="one entry"):
        redacto.redact_batch(names, extra_spans=[None])
    with pytest.raises(TypeError, match="texts\\[1\\]"):
        redacto.redact_batch(["a", 2])  # type: ignore[list-item]
    with pytest.raises(TypeError, match="redact\\(\\)"):
        redacto.redact_batch("one text")
    with pytest.raises(ValueError, match="threads"):
        redacto.redact_batch(names, threads=0)
    with pytest.warns(redacto.NoKeyWarning):
        redacto.redact_batch(names, operators=PSEUDO)


def test_batch_results_are_ordinary_result_objects() -> None:
    from redacto.types import OperatorResult, RedactResult

    # The binding builds these without __init__; that stays valid only without __post_init__.
    assert not hasattr(RedactResult, "__post_init__")
    assert not hasattr(OperatorResult, "__post_init__")
    [got] = redacto.redact_batch(["mail jane@example.com"])
    want = redacto.redact("mail jane@example.com")
    assert type(got) is RedactResult and type(got.items[0]) is OperatorResult
    assert got == want and repr(got) == repr(want) and got.to_dict() == want.to_dict()
    assert hash(got.items[0]) == hash(want.items[0])
    with pytest.raises(AttributeError):
        got.text = "x"  # type: ignore[misc]


def test_batch_leaves_the_garbage_collector_as_it_found_it() -> None:
    import gc

    assert gc.isenabled()
    redacto.redact_batch(["mail jane@example.com"] * 10)
    assert gc.isenabled()
    gc.disable()
    try:
        redacto.redact_batch(["mail jane@example.com"] * 10)
        assert not gc.isenabled()
    finally:
        gc.enable()
