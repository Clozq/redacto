"""Flags values in code, tests and fixtures that don't look synthetic (D-09: no real PII).

F01 checks emails; F02 adds phones, cards, SSNs and keys as their detectors land.
"""

import re
from collections.abc import Iterable
from pathlib import Path

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
RESERVED_DOMAINS = {"example.com", "example.org", "example.net", "localhost"}
RESERVED_SUFFIXES = (".example", ".invalid", ".test", ".localhost")

# Code and tests too: detector tests hold most sample values (D-09 covers code, tests, fixtures).
FIXTURE_DIRS = ["crates", "bindings", "python", "tests", "examples", "bench"]
FIXTURE_SUFFIXES = {
    ".jsonl",
    ".json",
    ".txt",
    ".csv",
    ".yaml",
    ".yml",
    ".log",
    ".md",
    ".py",
    ".pyi",
    ".rs",
    ".toml",
}


def is_reserved(domain: str) -> bool:
    d = domain.lower().rstrip(".")
    return (
        d in RESERVED_DOMAINS
        or any(d.endswith("." + r) for r in RESERVED_DOMAINS)
        or d.endswith(RESERVED_SUFFIXES)
    )


def fixture_files(root: Path) -> list[Path]:
    out: list[Path] = []
    for d in FIXTURE_DIRS:
        base = root / d
        if base.is_dir():
            out += [p for p in base.rglob("*") if p.is_file() and p.suffix in FIXTURE_SUFFIXES]
    return sorted(out)


def find_real_values(files: Iterable[Path]) -> list[str]:
    """Return `path:line: value` for every non-synthetic value found."""
    hits: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for n, line in enumerate(text.splitlines(), start=1):
            for m in EMAIL.finditer(line):
                if not is_reserved(m.group(1)):
                    hits.append(f"{path}:{n}: {m.group(0)}")
    return hits
