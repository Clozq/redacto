"""Reading configs: YAML or JSON files, or mappings, into the one JSON shape the core checks.

The core validates everything (and names the rule at fault). This module only reads files: the
config itself, and dictionary terms files (`path`, one term per line, relative to the config).
"""

import json
from collections.abc import Mapping
from importlib import resources
from pathlib import Path
from typing import Any

from redacto._optional import require


def load_file(path: Path) -> Any:
    """Parse a `.yaml`/`.yml` (needs the `[yaml]` extra) or `.json` config file."""
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8")
    if suffix in (".yaml", ".yml"):
        yaml = require("yaml", "yaml")
        loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
        return yaml.load(text, Loader=loader)  # noqa: S506 - a safe loader
    if suffix == ".json":
        return json.loads(text)
    raise ValueError(f"config file must end in .yaml, .yml or .json: {path}")


def _terms_file(path: Path, name: str) -> list[str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ValueError(f"dictionary {name!r}: cannot read terms file {path}: {exc}") from exc
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


def prepare(config: Mapping[str, Any], base_dir: Path) -> dict[str, Any]:
    """A JSON-ready copy of `config` with dictionary `path`s read into `terms`."""
    if not isinstance(config, Mapping):
        raise TypeError("config must be a mapping (or a path to a YAML/JSON file)")
    out = dict(config)
    dictionaries = out.get("dictionaries")
    if isinstance(dictionaries, list):
        prepared = []
        for i, d in enumerate(dictionaries):
            if isinstance(d, Mapping) and "path" in d:
                d = dict(d)
                name = str(d.get("name", f"dictionaries[{i}]"))
                terms = list(d.get("terms") or []) + _terms_file(
                    base_dir / str(d.pop("path")), name
                )
                d["terms"] = terms
            prepared.append(d)
        out["dictionaries"] = prepared
    return out


def config_schema() -> dict[str, Any]:
    """The JSON Schema (draft 2020-12) for redacto config files."""
    text = resources.files("redacto").joinpath("config.schema.json").read_text(encoding="utf-8")
    schema: dict[str, Any] = json.loads(text)
    return schema
