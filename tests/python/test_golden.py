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
}

CASES = all_cases()


def test_golden_cases_exist() -> None:
    assert CASES


@pytest.mark.parametrize(("at", "case"), CASES, ids=[at for at, _ in CASES])
def test_golden(at: str, case: dict[str, Any]) -> None:
    runner = RUNNERS.get(case["fn"])
    assert runner is not None, f"{at}: no Python runner for fn {case['fn']!r}"
    assert runner(case["input"]) == case["expected"], at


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
