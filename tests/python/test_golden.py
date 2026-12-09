import io
import logging
from collections.abc import Callable
from typing import Any

import pytest
import redacto
from golden import GOLDEN, PYTHON_GOLDEN, all_cases
from redacto.compat import presidio
from redacto.integrations.logging import RedactingFilter

# One runner per golden `fn`. A golden file with an unknown `fn` fails, as it does in Rust.
RUNNERS: dict[str, Callable[[dict[str, Any]], Any]] = {
    "char_offset": lambda i: redacto.char_offset(i["text"], i["byte"]),
    "analyze": lambda i: [
        [r.entity_type, r.start, r.end, r.score]
        for r in redacto.analyze(i["text"], i.get("entities"), i.get("score_threshold", 0.0))
    ],
    "redact": lambda i: _redact(i),
    "redactor_redact": lambda i: _redactor_redact(i),
    "presidio_analyze": lambda i: _presidio_analyze(i),
    "presidio_anonymize": lambda i: _presidio_anonymize(i),
    "logging_filter": lambda i: _logging_filter(i),
    "session_restore": lambda i: _session_restore(i),
    "analyze_config": lambda i: [
        [r.entity_type, r.start, r.end, r.score]
        for r in redacto.Redactor(i["config"]).analyze(
            i["text"], i.get("entities"), i.get("score_threshold", 0.0), i.get("extra_spans")
        )
    ],
}


def _result(r: Any) -> dict[str, Any]:
    return {
        "text": r.text,
        "items": [[x.start, x.end, x.entity_type, x.text, x.operator] for x in r.items],
    }


def _pieces(text: str, size: int = 3) -> list[str]:
    return [text[i : i + size] for i in range(0, len(text), size)]


VAULT_KEY = "FAKE-golden-vault-key"


def _session_restore(i: dict[str, Any]) -> str:
    session = redacto.Session(i["key"])
    redacto.redact(i["text"], operators={"DEFAULT": {"type": "pseudonym"}}, session=session)
    restored = session.restore(i["reply"])
    # Streams, bytes and a vault carried to a fresh session all give the same text.
    assert "".join(session.restore_stream(_pieces(i["reply"], 1))) == restored
    raw = i["reply"].encode()
    assert b"".join(session.restore_stream([raw[:5], raw[5:]])) == restored.encode()
    fresh = redacto.Session(i["key"])
    assert fresh.import_vault(session.export_vault(VAULT_KEY), VAULT_KEY) == session.vault_size
    assert fresh.restore(i["reply"]) == restored
    session.forget()
    assert session.restore(i["reply"]) == i["reply"] and session.vault_size == 0
    return restored


def _redactor_redact(i: dict[str, Any]) -> dict[str, Any]:
    redactor = redacto.Redactor.from_config(i["config"], key=i["key"])
    result = _result(
        redactor.redact(i["text"], operators=i["operators"], session=redactor.session())
    )
    # The streaming entry points must give the same text for every case.
    streamed = redactor.redact_stream(
        _pieces(i["text"]), operators=i["operators"], session=redactor.session()
    )
    assert "".join(streamed) == result["text"]
    out = io.BytesIO()
    redactor.redact_file(
        io.BytesIO(i["text"].encode()), out, operators=i["operators"], session=redactor.session()
    )
    assert out.getvalue().decode() == result["text"]
    batch = redactor.redact_batch([i["text"]], operators=i["operators"], session=redactor.session())
    assert [b.text for b in batch] == [result["text"]]
    return result


def _presidio_analyze(i: dict[str, Any]) -> list[list[Any]]:
    found = presidio.AnalyzerEngine().analyze(
        text=i["text"],
        language="en",
        entities=i.get("entities"),
        score_threshold=i.get("score_threshold"),
        allow_list=i.get("allow_list"),
    )
    return [[r.entity_type, r.start, r.end, r.score] for r in found]


def _presidio_anonymize(i: dict[str, Any]) -> dict[str, Any]:
    results = [presidio.RecognizerResult(*r) for r in i["results"]]
    ops = {k: presidio.OperatorConfig(name, params) for k, (name, params) in i["operators"].items()}
    return _result(presidio.AnonymizerEngine().anonymize(i["text"], results, ops))


def _logging_filter(i: dict[str, Any]) -> dict[str, Any]:
    record = logging.LogRecord("app", logging.INFO, __file__, 1, i["msg"], tuple(i["args"]), None)
    for name, value in i["fields"].items():
        setattr(record, name, value)
    assert RedactingFilter(fields=list(i["fields"])).filter(record)
    return {"msg": record.getMessage(), "fields": {k: getattr(record, k) for k in i["fields"]}}


def _redact(i: dict[str, Any]) -> dict[str, Any]:
    def session() -> redacto.Session:
        return redacto.Session(i["key"], hash_length=i.get("hash_length", 8))

    r = redacto.redact(i["text"], operators=i.get("operators"), session=session())
    ops = i.get("operators")
    streamed = redacto.redact_stream(_pieces(i["text"], 2), operators=ops, session=session())
    assert "".join(streamed) == r.text
    out = io.BytesIO()
    redacto.redact_file(io.BytesIO(i["text"].encode()), out, operators=ops, session=session())
    assert out.getvalue().decode() == r.text
    batch = redacto.redact_batch([i["text"]] * 3, operators=ops, session=session(), threads=2)
    assert all(b == r for b in batch)
    return {
        "text": r.text,
        "items": [[x.start, x.end, x.entity_type, x.text, x.operator] for x in r.items],
    }


CASES = all_cases() + all_cases(PYTHON_GOLDEN)


def test_golden_cases_exist() -> None:
    assert CASES


@pytest.mark.parametrize(("at", "case"), CASES, ids=[at for at, _ in CASES])
def test_golden(at: str, case: dict[str, Any]) -> None:
    runner = RUNNERS.get(case["fn"])
    assert runner is not None, f"{at}: no Python runner for fn {case['fn']!r}"
    assert runner(case["input"]) == case["expected"], at


def _load_tool(name: str) -> Any:
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, GOLDEN / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_redact_goldens_match_their_independent_source() -> None:
    """`redact_cases.jsonl` equals what the independent (blake3-package) generator computes."""
    committed = (GOLDEN / "redact_cases.jsonl").read_text(encoding="utf-8")
    assert committed == _load_tool("make_redact").render()


def test_python_goldens_match_their_source() -> None:
    committed = (PYTHON_GOLDEN / "api_cases.jsonl").read_text(encoding="utf-8")
    assert committed == _load_tool("make_python").render(), "regenerate python/api_cases.jsonl"


def test_rules_goldens_match_their_source() -> None:
    committed = (GOLDEN / "rules_cases.jsonl").read_text(encoding="utf-8")
    assert committed == _load_tool("make_rules").render(), "regenerate rules_cases.jsonl"


def test_analyze_goldens_match_their_source() -> None:
    """The committed `analyze_*.jsonl` files equal what the hand-written case list renders."""
    import importlib.util

    tool = GOLDEN / "tools" / "make_analyze.py"
    spec = importlib.util.spec_from_file_location("make_analyze", tool)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for name in module.CASES:
        committed = (GOLDEN / f"analyze_{name}.jsonl").read_text(encoding="utf-8")
        assert committed == module.render(name), f"regenerate analyze_{name}.jsonl"
