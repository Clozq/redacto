import importlib
import importlib.util
import sys
from pathlib import Path

import pytest

# (integration module, framework module it needs, extra that installs it)
INTEGRATIONS = [
    ("fastapi", "starlette", "fastapi"),
    ("django", "django", "django"),
    ("drf", "rest_framework", "drf"),
    ("polars", "polars", "polars"),
    ("pandas", "pandas", "pandas"),
    ("langchain", "langchain_core", "langchain"),
    ("llamaindex", "llama_index.core", "llamaindex"),
]


def _installed(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except ModuleNotFoundError:  # parent package missing
        return False


@pytest.mark.parametrize(("name", "framework", "extra"), INTEGRATIONS, ids=lambda v: str(v))
def test_missing_extra_names_the_install_command(
    name: str, framework: str, extra: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The dev environment has every extra, so hide the framework instead of skipping: a None
    # entry makes its import fail as if it were not installed. Both entries come back after.
    monkeypatch.delitem(sys.modules, f"redacto.integrations.{name}", raising=False)
    monkeypatch.setitem(sys.modules, framework, None)
    with pytest.raises(ImportError, match=rf"pip install 'redacto\[{extra}\]'"):
        importlib.import_module(f"redacto.integrations.{name}")


def test_core_install_has_no_python_dependencies() -> None:
    import tomllib

    pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
    project = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]
    assert project["dependencies"] == []
    # Every integration has an extra; `yaml` (config files) is the one extra that is not one.
    extras = {extra for _, _, extra in INTEGRATIONS} | {"yaml"}
    assert set(project["optional-dependencies"]) == extras


def test_broken_framework_install_is_not_reported_as_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from redacto._optional import require

    pkg = tmp_path / "brokenframework"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("import redacto_missing_dependency_of_the_framework\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    with pytest.raises(ModuleNotFoundError) as info:
        require("brokenframework", "x")
    assert info.value.name == "redacto_missing_dependency_of_the_framework"
    assert "pip install" not in str(info.value)
