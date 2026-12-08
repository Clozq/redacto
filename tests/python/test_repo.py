from pathlib import Path

import yaml


def test_license_is_apache_2(root: Path) -> None:
    text = (root / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in text
    assert "Version 2.0, January 2004" in text


def test_every_package_ships_license_and_notice(root: Path) -> None:
    for package in [root, root / "crates/redacto-core"]:
        for name in ["LICENSE", "NOTICE"]:
            assert (package / name).is_file(), f"{package.name} is missing {name}"


def test_ci_runs_make_check_on_three_systems(root: Path) -> None:
    ci = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    job = ci["jobs"]["check"]
    assert set(job["strategy"]["matrix"]["os"]) == {
        "ubuntu-latest",
        "macos-latest",
        "windows-latest",
    }
    assert any("make check" in str(step.get("run", "")) for step in job["steps"])
