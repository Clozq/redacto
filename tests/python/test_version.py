import re
from pathlib import Path

import redacto


def test_version_matches_the_crate(root: Path) -> None:
    cargo = (root / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"', cargo, re.MULTILINE)
    assert match is not None
    assert redacto.__version__ == match.group(1)
