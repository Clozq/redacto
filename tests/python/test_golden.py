from collections.abc import Callable
from typing import Any

import pytest
import redacto
from golden import GOLDEN, all_cases

# One runner per golden `fn`. A golden file with an unknown `fn` fails, as it does in Rust.
RUNNERS: dict[str, Callable[[dict[str, Any]], Any]] = {
    "char_offset": lambda i: redacto.char_offset(i["text"], i["byte"]),
    "analyze": lambda i: [
        [r.entity_type, r.start, r.end, r.score]
        for r in redacto.analyze(i["text"], i.get("entities"), i.get("score_threshold", 0.0))
    ],
    "redact": lambda i: _redact(i),
    "analyze_config": lambda i: [
        [r.entity_type, r.start, r.end, r.score]
        for r in redacto.Redactor(i["config"]).analyze(
            i["text"], i.get("entities"), i.get("score_threshold", 0.0), i.get("extra_spans")
        )
    ],
}


def _redact(i: dict[str, Any]) -> dict[str, Any]:
    session = redacto.Session(i["key"], hash_length=i.get("hash_length", 8))
    r = redacto.redact(i["text"], operators=i.get("operators"), session=session)
    return {
        "text": r.text,
        "items": [[x.start, x.end, x.entity_type, x.text, x.operator] for x in r.items],
    }


CASES = all_cases()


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
