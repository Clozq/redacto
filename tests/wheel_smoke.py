"""Smoke test for an installed wheel (F12 T1): run with the clean environment's Python.

    python -I tests/wheel_smoke.py [WHEEL_OR_SDIST ...]

Imports redacto from the environment (not the source tree), redacts a sample with pseudonyms,
runs the `redacto` command and `python -m redacto` through a vault round trip, and checks every
file given is at most 10 MB. Exits non-zero on the first failure. Values are synthetic (D-09).
"""

import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

LIMIT = 10 * 1024 * 1024
TEXT = "Mail jane@example.com or call +1 212-555-0123 from 203.0.113.7\n"


def check(ok: bool, what: str) -> None:
    if not ok:
        sys.exit(f"smoke: FAIL {what}")
    print(f"smoke: ok   {what}")


def main(files: list[str]) -> None:
    for name in files:
        size = Path(name).stat().st_size
        check(size <= LIMIT, f"{Path(name).name} is {size / 1e6:.1f} MB (<= 10 MB)")

    import redacto

    here = Path(redacto.__file__).resolve()
    check(
        "site-packages" in here.parts, f"redacto {redacto.__version__} imported from {here.parent}"
    )
    r = redacto.redact(TEXT, operators={"DEFAULT": {"type": "pseudonym"}}, key="FAKE-smoke-key")
    check("jane@example.com" not in r.text and len(r.items) == 3, "redact with pseudonyms")

    exe = shutil.which("redacto", path=sysconfig.get_path("scripts"))
    check(exe is not None, "console script installed with the package")
    assert exe is not None
    env = {
        **os.environ,
        "SMOKE_KEY": "FAKE-smoke-key",
        "SMOKE_VAULT": "FAKE-smoke-vault-0123456789",
    }
    with tempfile.TemporaryDirectory() as tmp:
        vault = str(Path(tmp) / "smoke.vault")
        common = ["--vault", vault, "--vault-key-env", "SMOKE_VAULT"]
        red = subprocess.run(
            [exe, "redact", "--pseudonym", "--key-env", "SMOKE_KEY", *common],
            input=TEXT.encode(), capture_output=True, env=env,
        )  # fmt: skip
        check(red.returncode == 0 and b"jane@example.com" not in red.stdout, "redacto redact")
        back = subprocess.run(
            [sys.executable, "-m", "redacto", "restore", *common],
            input=red.stdout, capture_output=True, env=env,
        )  # fmt: skip
        check(back.returncode == 0 and back.stdout.decode() == TEXT, "python -m redacto restore")


if __name__ == "__main__":
    main(sys.argv[1:])
