"""F12 CLI: streaming redact with a config (T2), exit codes (T3), vault round trip (T4) and
analyze output (T5). Every value is synthetic (D-09)."""

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import redacto

KEY = "FAKE-cli-pseudonym-key"
VAULT_KEY = "FAKE-cli-vault-key-0123456789"
TEXT = (
    "Mail jane@example.com or call +1 212-555-0123.\n"
    "Grüße — server 203.0.113.7 said hi to zoe@example.org\n"
)
# The child prints its own peak RSS (bytes) on stderr after running the CLI.
PEAK = (
    "import resource, runpy, sys\n"
    "sys.argv = ['redacto', *sys.argv[1:]]\n"
    "try:\n"
    "    runpy.run_module('redacto', run_name='__main__')\n"
    "except SystemExit:\n"
    "    pass\n"
    "peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss\n"
    "print(peak if sys.platform == 'darwin' else peak * 1024, file=sys.stderr)\n"
)


def cli(
    *args: str, stdin: bytes = b"", env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[bytes]:
    full: dict[str, str] = {
        **os.environ,
        "REDACTO_KEY": KEY,
        "REDACTO_VAULT_KEY": VAULT_KEY,
        **(env or {}),
    }
    return subprocess.run(
        [sys.executable, "-m", "redacto", *args], input=stdin, capture_output=True, env=full
    )


# T2 ---------------------------------------------------------------------------------------------
def test_redact_stdin_with_yaml_config_equals_the_library(tmp_path: Path) -> None:
    config = tmp_path / "rules.yaml"
    config.write_text(
        "rules:\n"
        "  - {name: ticket, entity: TICKET_ID, pattern: 'TCK-[0-9]{6}'}\n"
        "operators:\n"
        "  DEFAULT: {type: pseudonym}\n"
        "  TICKET_ID: {type: replace, new_value: '<TICKET>'}\n"
    )
    text = TEXT + "see TCK-123456 again\n"
    got = cli("redact", "--config", str(config), "--key-env", "REDACTO_KEY", stdin=text.encode())
    assert got.returncode == 0, got.stderr
    want = redacto.Redactor.from_config(config, key=KEY).redact(text).text
    assert got.stdout.decode() == want
    assert "jane@example.com" not in want and "<TICKET>" in want


def test_redact_files_in_turn_share_one_session(tmp_path: Path) -> None:
    a, b = tmp_path / "a.log", tmp_path / "b.log"
    a.write_text("from jane@example.com\n", newline="\n")
    b.write_text("to jane@example.com\n", newline="\n")
    got = cli(
        "redact", "--pseudonym", "--key-env", "REDACTO_KEY", str(a), "-", str(b), stdin=b"x\n"
    )
    assert got.returncode == 0, got.stderr
    first, middle, last = got.stdout.decode().splitlines()
    assert first.split()[-1] == last.split()[-1] and middle == "x"


@pytest.mark.skipif(os.name != "posix", reason="peak RSS via the resource module")
def test_redact_streams_in_constant_memory(tmp_path: Path) -> None:
    block = ("2026-12-08 INFO login ok for jane@example.com from 203.0.113.7\n" * 1000).encode()
    peaks = []
    for mb in (16, 128):
        src = tmp_path / f"in-{mb}.log"
        with src.open("wb") as f:
            for _ in range(mb * (1 << 20) // len(block)):
                f.write(block)
        with src.open("rb") as stdin:
            run = subprocess.run(
                [sys.executable, "-c", PEAK, "redact"],
                stdin=stdin,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                check=True,
            )
        src.unlink()
        peaks.append(int(run.stderr.decode().split()[-1]) / (1 << 20))
    assert peaks[1] < peaks[0] + 24, f"peak RSS {peaks[0]:.0f} MB -> {peaks[1]:.0f} MB"


# T3 ---------------------------------------------------------------------------------------------
def test_exit_codes(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps({"rules": [{"name": "r", "entity": "X", "pattern": "("}]}), newline="\n"
    )
    vault = tmp_path / "v.vault"
    assert cli("redact", stdin=b"ok\n").returncode == 0
    assert cli("analyze", str(tmp_path / "missing.log")).returncode == 1
    assert cli("redact", "--config", str(tmp_path / "missing.yaml")).returncode == 2
    bad_run = cli("redact", "--config", str(bad))
    assert bad_run.returncode == 2 and b"'r'" in bad_run.stderr  # names the rule
    assert cli("redact", "--entities", "NOT_AN_ENTITY", stdin=b"x").returncode == 2
    assert cli().returncode == 2  # no command
    assert cli("restore", stdin=b"x").returncode == 2  # nothing to restore from
    assert cli("redact", "--vault", str(vault)).returncode == 2  # vault without its key
    unset = cli("redact", "--key-env", "REDACTO_NOT_SET", env={"REDACTO_NOT_SET": ""})
    assert unset.returncode == 3 and b"REDACTO_NOT_SET" in unset.stderr
    short = cli("redact", "--vault", str(vault), "--vault-key-env", "SHORT", env={"SHORT": "FAKE"})
    assert short.returncode == 3
    assert not vault.exists()


def test_config_and_key_mistakes_never_escape_as_tracebacks(tmp_path: Path) -> None:
    broken = tmp_path / "broken.yaml"
    broken.write_text("rules: [\n", newline="\n")
    listed = tmp_path / "list.json"
    listed.write_text("[1, 2]", newline="\n")
    for config in (broken, listed):
        got = cli("redact", "--config", str(config), stdin=b"x")
        assert got.returncode == 2 and b"Traceback" not in got.stderr, got.stderr
    if sys.platform != "win32":
        raw = KEY.encode() + b"\xff\xfe"  # random-byte keys need not be UTF-8
        got = subprocess.run(
            [sys.executable, "-m", "redacto", "redact", "--pseudonym", "--key-env", "RAW_KEY"],
            input=b"jane@example.com",
            capture_output=True,
            env={**os.environb, b"RAW_KEY": raw},
        )
        assert got.returncode == 0 and got.stderr == b"", got.stderr


def test_vault_folder_problems_fail_before_any_output(tmp_path: Path) -> None:
    vault = tmp_path / "missing-dir" / "run.vault"
    common = ["--vault", str(vault), "--vault-key-env", "REDACTO_VAULT_KEY"]
    got = cli("redact", "--pseudonym", "--key-env", "REDACTO_KEY", *common, stdin=TEXT.encode())
    assert got.returncode == 1 and got.stdout == b""


def test_vault_is_kept_when_the_run_stops_early(tmp_path: Path) -> None:
    vault = tmp_path / "run.vault"
    common = ["--vault", str(vault), "--vault-key-env", "REDACTO_VAULT_KEY"]
    src = tmp_path / "in.log"
    src.write_text("from jane@example.com\n", newline="\n")
    got = cli("redact", "--pseudonym", "--key-env", "REDACTO_KEY", *common, str(src), "missing.log")
    assert got.returncode == 1 and vault.exists()
    back = cli("restore", *common, stdin=got.stdout)
    assert back.stdout.decode() == "from jane@example.com\n"


def test_exit_codes_are_documented() -> None:
    help_text = cli("--help").stdout.decode()
    for line in ("0  success", "1  an input", "2  bad usage or bad config", "3  bad key"):
        assert line in help_text


def test_version() -> None:
    got = cli("--version")
    assert got.returncode == 0 and got.stdout.decode().strip() == f"redacto {redacto.__version__}"


# T4 ---------------------------------------------------------------------------------------------
def test_vault_round_trip_owner_only_and_no_key_in_messages(tmp_path: Path) -> None:
    vault = tmp_path / "run.vault"
    common = ["--vault", str(vault), "--vault-key-env", "REDACTO_VAULT_KEY"]
    red = cli("redact", "--pseudonym", "--key-env", "REDACTO_KEY", *common, stdin=TEXT.encode())
    assert red.returncode == 0, red.stderr
    assert "jane@example.com" not in red.stdout.decode()
    if os.name == "posix":
        assert stat.S_IMODE(vault.stat().st_mode) == 0o600
    # A second run adds to the vault; both outputs restore.
    more = cli(
        "redact", "--pseudonym", "--key-env", "REDACTO_KEY", *common, stdin=b"ann@example.net"
    )
    assert more.returncode == 0, more.stderr
    back = cli("restore", *common, stdin=red.stdout + more.stdout)
    assert back.returncode == 0, back.stderr
    assert back.stdout.decode() == TEXT + "ann@example.net"
    wrong = cli(
        "restore", *common, stdin=red.stdout, env={"REDACTO_VAULT_KEY": "FAKE-other-vault-key-000"}
    )
    assert wrong.returncode == 3
    vault.write_bytes(vault.read_bytes()[:-3])  # damaged
    damaged = cli("restore", *common, stdin=red.stdout)
    assert damaged.returncode == 3
    for run in (red, more, back, wrong, damaged):
        for secret in (KEY, VAULT_KEY, "jane@example.com"):
            assert secret.encode() not in run.stderr


def test_unkeyed_pseudonyms_warn_on_stderr() -> None:
    got = cli("redact", "--pseudonym", stdin=b"jane@example.com")
    assert got.returncode == 0
    assert got.stderr.startswith(b"redacto: warning:")


# T5 ---------------------------------------------------------------------------------------------
def test_analyze_json_lines_offsets_lines_and_columns(tmp_path: Path) -> None:
    src = tmp_path / "in.txt"
    src.write_bytes(TEXT.encode())  # no newline translation on Windows
    got = cli("analyze", str(src))
    assert got.returncode == 0, got.stderr
    rows = [json.loads(line) for line in got.stdout.decode().splitlines()]
    want = redacto.analyze(TEXT)
    assert [(r["start"], r["end"], r["entity_type"]) for r in rows] == [
        (w.start, w.end, w.entity_type) for w in want
    ]
    lines = TEXT.splitlines(keepends=True)
    for row in rows:
        assert "value" not in row and row["file"] == str(src)
        line = lines[row["line"] - 1]
        offset = sum(len(x) for x in lines[: row["line"] - 1])
        assert row["start"] == offset + row["column"] - 1
        assert line[row["column"] - 1 :].startswith(TEXT[row["start"] : row["end"]])
    zoe = next(r for r in rows if r["line"] == 2 and r["entity_type"] == "EMAIL_ADDRESS")
    assert TEXT[zoe["start"] : zoe["end"]] == "zoe@example.org"  # characters, not bytes
    assert zoe["column"] == TEXT.splitlines()[1].index("zoe") + 1


def test_analyze_show_values_and_stdin() -> None:
    got = cli("analyze", "--show-values", "--entities", "EMAIL_ADDRESS", stdin=TEXT.encode())
    rows = [json.loads(line) for line in got.stdout.decode().splitlines()]
    assert [r["value"] for r in rows] == ["jane@example.com", "zoe@example.org"]
    assert {r["file"] for r in rows} == {"<stdin>"}


@pytest.mark.skipif(os.name != "posix", reason="needs a shell pipe")
def test_broken_pipe_is_quiet(tmp_path: Path) -> None:
    src = tmp_path / "big.log"
    src.write_text("jane@example.com\n" * 200_000, newline="\n")
    vault = tmp_path / "run.vault"
    cmd = (
        f"{sys.executable} -m redacto redact --pseudonym --key-env REDACTO_KEY --vault {vault}"
        f" --vault-key-env REDACTO_VAULT_KEY {src} | head -1"
    )
    env = {**os.environ, "REDACTO_KEY": KEY, "REDACTO_VAULT_KEY": VAULT_KEY}
    got = subprocess.run(cmd, shell=True, capture_output=True, env=env)
    assert got.stdout.startswith(b"<EMAIL_ADDRESS_") and b"Traceback" not in got.stderr
    back = cli("restore", "--vault", str(vault), "--vault-key-env", "REDACTO_VAULT_KEY",
               stdin=got.stdout)  # fmt: skip
    assert back.stdout == b"jane@example.com\n"  # the vault was still written


def test_a_key_given_where_its_variable_name_belongs_is_never_echoed(tmp_path: Path) -> None:
    mistaken = "FAKE secret key value 0123456789"
    r = cli("redact", "--pseudonym", "--key-env", mistaken, stdin=b"x")
    assert r.returncode == 3 and mistaken.encode() not in r.stderr
    from redacto._web import key_from_env

    with pytest.raises(ValueError) as caught:
        key_from_env(mistaken)
    assert mistaken not in str(caught.value)
