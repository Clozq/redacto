"""Shared reader for the golden files the Rust and Python tests both run."""

import json
from pathlib import Path
from typing import Any

GOLDEN = Path(__file__).resolve().parents[1] / "golden"
#: Goldens for the Python-only API (Redactor, compat, logging); the Rust runner never reads them.
PYTHON_GOLDEN = GOLDEN / "python"


def all_cases(folder: Path = GOLDEN) -> list[tuple[str, dict[str, Any]]]:
    """Every case in every `*.jsonl` of `folder` (default: the shared Rust + Python goldens),
    as (`file:line`, case)."""
    out: list[tuple[str, dict[str, Any]]] = []
    for path in sorted(folder.glob("*.jsonl")):
        lines = path.read_text(encoding="utf-8").splitlines()
        for n, line in enumerate(lines, start=1):
            if line.strip():
                out.append((f"{path.name}:{n}", json.loads(line)))
    return out
