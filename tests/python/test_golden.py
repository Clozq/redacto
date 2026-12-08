from collections.abc import Callable
from typing import Any

import pytest
import redacto
from golden import all_cases

# One runner per golden `fn`. A golden file with an unknown `fn` fails, as it does in Rust.
RUNNERS: dict[str, Callable[[dict[str, Any]], Any]] = {
    "char_offset": lambda i: redacto.char_offset(i["text"], i["byte"]),
}

CASES = all_cases()


def test_golden_cases_exist() -> None:
    assert CASES


@pytest.mark.parametrize(("at", "case"), CASES, ids=[at for at, _ in CASES])
def test_golden(at: str, case: dict[str, Any]) -> None:
    runner = RUNNERS.get(case["fn"])
    assert runner is not None, f"{at}: no Python runner for fn {case['fn']!r}"
    assert runner(case["input"]) == case["expected"], at
