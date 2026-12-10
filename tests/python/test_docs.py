"""F13: every code block in the repo's Markdown runs (T1), BENCHMARK.md is the committed
results rendered (T2), the Presidio migration is a one-line import change (T3). The detection
page's found/missed claims are asserts inside its own code block (T4), so T1 runs them.

Every Markdown file in the repo is a page (build and tool folders aside), and every fence line on
it must open or close a block this runner parses, so no block hides from it. How a page runs, in
a fresh folder holding the sample files below (a page outside README/docs runs in a copy of its
own folder, e.g. an example project):
- ```python blocks: joined in order into one script, run in its own process. The DRF page gets a
  settings preamble first, as a project's settings module would provide; pages that write Django
  settings get a postamble that loads them into Django, runs its system checks, applies `LOGGING`
  and builds each `MIDDLEWARE` entry;
- ```sh blocks: each command runs with bash; installing and developer commands (pip, uv, make,
  git, cargo) and servers (runserver) are skipped, as they need the network, the source tree or
  never exit;
- ```yaml / ```json blocks must parse; a block named after its language (```yaml rules.yaml) is
  written to that file first, for the page's code to use;
- ```text blocks are shown output: each must appear in what the page's code printed. ```diff
  blocks are checked by T3. Any other language fails the test.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "bench"))

import report  # noqa: E402

# The pages' examples are POSIX shell and paths; CI runs them on Linux and macOS.
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="examples are POSIX shell")

NOT_PAGES = {"target", "node_modules", "__pycache__"}
PAGES = sorted(
    p
    for p in ROOT.rglob("*.md")
    if not any(part.startswith(".") or part in NOT_PAGES for part in p.relative_to(ROOT).parts)
)
RUN, DATA, SHOWN = {"python", "sh"}, {"yaml", "json"}, {"text", "diff"}
SKIPPED_COMMANDS = ("pip ", "uv ", "make ", "git ", "cargo ")
SERVERS = ("runserver",)
ENV = {"REDACTO_KEY": "FAKE-docs-pseudonym-key", "REDACTO_VAULT_KEY": "FAKE-docs-vault-key-0123"}
SAMPLES = {
    "app.log": "2026-12-08 INFO login jane@example.com from 203.0.113.7\n"
    "2026-12-08 WARN card 4111 1111 1111 1111 declined\n",
    "chat.txt": "Please email jane@example.com about ticket 42.\n",
    "reply.txt": "I have written to the customer.\n",
    "rules.yaml": "rules:\n  - {name: ticket, entity: TICKET_ID, pattern: 'ticket [0-9]+'}\n",
}
DJANGO = """
import django
from django.conf import settings

settings.configure(
    INSTALLED_APPS=["django.contrib.contenttypes", "django.contrib.auth", "rest_framework",
                    "redacto.integrations.django"],
    REDACTO={"KEY_ENV": "REDACTO_KEY"},
)
django.setup()
"""
DJANGO_CHECK = """

# --- doc test postamble: load the settings above into Django and check them ---
import logging.config as _logging_config

import django as _django
from django.conf import settings as _settings
from django.core import checks as _checks
from django.utils.module_loading import import_string as _import_string

_settings.configure(**{_k: _v for _k, _v in dict(globals()).items() if _k.isupper()})
_django.setup()
_errors = [_m for _m in _checks.run_checks() if _m.level >= _checks.ERROR]
assert not _errors, _errors
if "LOGGING" in globals():
    _logging_config.dictConfig(LOGGING)
for _path in MIDDLEWARE:
    _import_string(_path)(lambda request: None)
"""
PREAMBLE = {"docs/integrations/drf.md": DJANGO}
POSTAMBLE = {"docs/integrations/django.md": DJANGO_CHECK, "README.md": DJANGO_CHECK}
FENCE = re.compile(r"^```([^\n]*)\n(.*?)^```", re.S | re.M)
ANY_FENCE = re.compile(r"^[ \t]*(?:`{3,}|~{3,})", re.M)


def blocks(page: Path) -> list[tuple[str, str, str]]:
    """(language, file name or "", code) for every fenced block."""
    text = page.read_text(encoding="utf-8")
    found = FENCE.findall(text)
    assert len(ANY_FENCE.findall(text)) == 2 * len(found), (
        f"{page}: a fence the runner cannot parse"
    )
    out = []
    for info, code in found:
        lang, _, name = info.strip().partition(" ")
        out.append((lang, name.strip(), code))
    return out


def commands(code: str) -> list[str]:
    joined = re.sub(r"\\\n\s*", " ", code)
    lines = [line.split(" #", 1)[0].strip() for line in joined.splitlines()]
    return [
        c
        for c in lines
        if c
        and not c.startswith("#")
        and not c.startswith(SKIPPED_COMMANDS)
        and not any(server in c for server in SERVERS)
    ]


@pytest.mark.parametrize("page", PAGES, ids=lambda p: str(p.relative_to(ROOT)))
def test_every_code_block_runs(page: Path, tmp_path: Path) -> None:
    for name, text in SAMPLES.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    rel = str(page.relative_to(ROOT))
    if page.parent != ROOT and not rel.startswith("docs/"):
        shutil.copytree(page.parent, tmp_path, dirs_exist_ok=True)
    found = blocks(page)
    printed = []
    for lang, name, code in found:
        assert lang in RUN | DATA | SHOWN, f"{page.name}: unchecked block language {lang!r}"
        if lang == "yaml":
            yaml.safe_load(code)
        elif lang == "json":
            json.loads(code)
        if name:
            (tmp_path / name).write_text(code, encoding="utf-8")
    env = {**os.environ, **ENV}
    python = [code for lang, _, code in found if lang == "python"]
    if python:
        script = tmp_path / "page.py"
        code = PREAMBLE.get(rel, "") + "\n\n".join(python) + POSTAMBLE.get(rel, "")
        script.write_text(code, encoding="utf-8")
        run = subprocess.run(
            [sys.executable, "-I", str(script)], cwd=tmp_path, env=env, capture_output=True
        )
        assert run.returncode == 0, f"{rel}:\n{run.stderr.decode()}"
        printed.append(run.stdout.decode())
    bin_dir = str(Path(sys.executable).parent)
    env["PATH"] = bin_dir + os.pathsep + env.get("PATH", "")
    for lang, _, code in found:
        if lang != "sh":
            continue
        for cmd in commands(code):
            run = subprocess.run(["bash", "-c", cmd], cwd=tmp_path, env=env, capture_output=True)
            assert run.returncode == 0, f"{rel}: {cmd}\n{run.stderr.decode()}"
            printed.append(run.stdout.decode())
    for lang, _, code in found:
        if lang == "text":
            assert code.strip() in "".join(printed), f"{rel}: shown output not printed:\n{code}"


def test_pages_are_found() -> None:
    names = {str(p.relative_to(ROOT)) for p in PAGES}
    for want in ("README.md", "BENCHMARK.md", "docs/detection.md", "docs/security.md",
                 "docs/presidio-migration.md", "docs/integrations/fastapi.md",
                 "examples/drf_project/README.md"):  # fmt: skip
        assert want in names


# T2 ---------------------------------------------------------------------------------------------
def test_benchmark_page_is_the_committed_results_rendered() -> None:
    results = json.loads((ROOT / "bench/results/latest.json").read_text())
    page = (ROOT / "BENCHMARK.md").read_text(encoding="utf-8")
    assert page == report.render(results), "BENCHMARK.md is stale: run make bench-report"
    raw = json.dumps(results)
    for number in re.findall(r"(?<![\w.])\d+\.\d+(?![\w.])", page):
        value = float(number)
        assert number in raw or any(
            abs(value - float(x)) < 0.005 for x in re.findall(r"\d+\.\d+", raw)
        ), number


# T3 ---------------------------------------------------------------------------------------------
def test_migration_is_a_one_line_import_change() -> None:
    page = ROOT / "docs/presidio-migration.md"
    diff = next(code for lang, _, code in blocks(page) if lang == "diff")
    script = next(code for lang, _, code in blocks(page) if lang == "python")
    before = [line[1:] for line in diff.splitlines() if not line.startswith("+")]
    after = [line[1:] for line in diff.splitlines() if not line.startswith("-")]
    assert after == script.splitlines()
    removed = [line for line in diff.splitlines() if line.startswith("-")]
    added = [line for line in diff.splitlines() if line.startswith("+")]
    assert len(added) == 1 and all("import" in line for line in removed + added)
    assert all(
        line.startswith(("-from presidio_", "+from redacto.compat.presidio"))
        for line in removed + added
    )
    assert len(before) - len(removed) == len(after) - len(added)
