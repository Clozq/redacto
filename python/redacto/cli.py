"""The `redacto` command: analyze, redact and restore files or standard input.

    redacto analyze app.log                      # one JSON line per finding
    cat app.log | redacto redact --config rules.yaml > clean.log
    redacto redact --pseudonym --key-env REDACTO_KEY --vault run.vault \\
        --vault-key-env REDACTO_VAULT_KEY chat.txt > safe.txt
    redacto restore --vault run.vault --vault-key-env REDACTO_VAULT_KEY reply.txt

Keys are read from environment variables named on the command line, never from arguments, so
they stay out of shell history and process lists. Messages go to standard error and never show
a key or vault content.
"""

import argparse
import bisect
import errno
import json
import os
import sys
import tempfile
import warnings
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import IO, Any, NoReturn

import redacto
from redacto import Redactor, Session, VaultError
from redacto._web import env_name_shown

OK, IO_ERROR, BAD_CONFIG, BAD_KEY = 0, 1, 2, 3
CHUNK = 1 << 20
EPILOG = """exit codes:
  0  success
  1  an input or output file could not be read or written
  2  bad usage or bad config (the message names the rule at fault)
  3  bad key: variable unset or empty, vault key under 16 bytes, wrong vault key or damaged vault
"""


class CliError(Exception):
    """Stop with this exit code and message."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(BAD_CONFIG, f"redacto: error: {message}\n")


def _parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="redacto",
        description="Find and redact PII and secrets in files or standard input.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"redacto {redacto.__version__}")
    commands = p.add_subparsers(dest="command", required=True, parser_class=_Parser)

    def command(name: str, help: str) -> argparse.ArgumentParser:
        c = commands.add_parser(
            name, help=help, description=help, epilog=EPILOG,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )  # fmt: skip
        c.add_argument("files", nargs="*", metavar="FILE", help="inputs (none or - : stdin)")
        return c

    def detecting(c: argparse.ArgumentParser) -> None:
        c.add_argument("--config", type=Path, help="YAML or JSON config (rules, operators...)")
        c.add_argument("--entities", help="comma-separated entity types to look for")
        c.add_argument("--threshold", type=float, default=0.0, help="minimum score")

    def vault(c: argparse.ArgumentParser) -> None:
        c.add_argument("--vault", type=Path, help="encrypted vault file")
        c.add_argument(
            "--vault-key-env", metavar="NAME", help="variable holding the vault key (16+ bytes)"
        )

    analyze = command("analyze", "Print one JSON line per finding.")
    detecting(analyze)
    analyze.add_argument("--show-values", action="store_true", help="include each found value")

    redact = command("redact", "Write the input with values replaced, streamed.")
    detecting(redact)
    redact.add_argument("--key-env", metavar="NAME", help="variable holding the pseudonym key")
    redact.add_argument(
        "--pseudonym", action="store_true", help="replace every entity with a stable pseudonym"
    )
    redact.add_argument(
        "--line-mode", action="store_true", help="cut only after newlines (faster for logs)"
    )
    vault(redact)

    restore = command("restore", "Put original values back from a vault, streamed.")
    vault(restore)
    return p


def _env_key(name: str | None, what: str) -> bytes | None:
    if name is None:
        return None
    # Raw bytes on POSIX: a key of random bytes need not be valid UTF-8.
    if sys.platform != "win32":
        value = os.environb.get(os.fsencode(name))
    else:
        text = os.environ.get(name)
        value = text.encode("utf-8", errors="surrogatepass") if text else None
    if not value:
        raise CliError(
            BAD_KEY, f"{what}: environment variable {env_name_shown(name)} is unset or empty"
        )
    return value


def _vault_key(args: argparse.Namespace) -> bytes | None:
    if args.vault is None:
        if args.vault_key_env is not None:
            raise CliError(BAD_CONFIG, "--vault-key-env needs --vault")
        return None
    if args.vault_key_env is None:
        raise CliError(BAD_CONFIG, "--vault needs --vault-key-env")
    key = _env_key(args.vault_key_env, "vault key")
    assert key is not None
    if len(key) < 16:
        raise CliError(BAD_KEY, f"vault key in {args.vault_key_env} must be at least 16 bytes")
    return key


def _redactor(args: argparse.Namespace, key: bytes | None) -> Redactor:
    try:
        if args.config is None:
            return Redactor(key=key)
        return Redactor.from_config(args.config, key=key)
    except OSError as e:
        raise CliError(BAD_CONFIG, f"config {args.config}: {e.strerror or e}") from None
    except Exception as e:  # invalid YAML/JSON, wrong shapes, a bad rule, a missing extra
        raise CliError(BAD_CONFIG, f"config {args.config}: {e}") from None


def _entities(args: argparse.Namespace) -> list[str] | None:
    if not args.entities:
        return None
    return [e.strip() for e in args.entities.split(",") if e.strip()]


def _inputs(files: Sequence[str]) -> Iterator[tuple[str, IO[bytes]]]:
    for name in files or ["-"]:
        if name == "-":
            yield "<stdin>", sys.stdin.buffer
            continue
        try:
            f = open(name, "rb")  # noqa: SIM115 - closed below, after the caller is done
        except OSError as e:
            raise CliError(IO_ERROR, f"{name}: {e.strerror or e}") from None
        with f:
            yield name, f


def _chunks(f: IO[bytes], name: str) -> Iterator[bytes]:
    # read1: whatever is available, up to 1 MiB, so `tail -f | redacto redact` keeps flowing.
    read = getattr(f, "read1", f.read)
    while True:
        try:
            piece = read(CHUNK)
        except OSError as e:
            raise CliError(IO_ERROR, f"{name}: {e.strerror or e}") from None
        if not piece:
            return
        yield piece


def _read_vault(session: Session, path: Path, key: bytes) -> None:
    try:
        blob = path.read_bytes()
    except OSError as e:
        raise CliError(IO_ERROR, f"vault {path}: {e.strerror or e}") from None
    try:
        session.import_vault(blob, key)
    except VaultError as e:
        raise CliError(BAD_KEY, f"vault {path}: {e}") from None


class _VaultFile:
    """A private (0600 on POSIX) temporary file beside the vault, made before any input is read,
    so a missing or read-only folder fails first; `commit` moves it into place complete."""

    def __init__(self, path: Path) -> None:
        self.path = path
        try:
            self.fd, self.tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        except OSError as e:
            raise CliError(IO_ERROR, f"vault {path}: {e.strerror or e}") from None

    def commit(self, blob: bytes) -> None:
        try:
            with os.fdopen(self.fd, "wb") as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
            os.replace(self.tmp, self.path)
        except OSError as e:
            Path(self.tmp).unlink(missing_ok=True)
            raise CliError(IO_ERROR, f"vault {self.path}: {e.strerror or e}") from None


def _analyze(args: argparse.Namespace, out: IO[bytes]) -> None:
    redactor = _redactor(args, None)
    entities = _entities(args)
    for name, f in _inputs(args.files):
        text = b"".join(_chunks(f, name)).decode("utf-8", errors="replace")
        lines = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
        try:
            found = redactor.analyze(text, entities, args.threshold)
        except ValueError as e:
            raise CliError(BAD_CONFIG, str(e)) from None
        for r in found:
            line = bisect.bisect_right(lines, r.start)
            row: dict[str, Any] = {
                "file": name,
                "line": line,
                "column": r.start - lines[line - 1] + 1,
                "start": r.start,
                "end": r.end,
                "entity_type": r.entity_type,
                "score": r.score,
            }
            if args.show_values:
                row["value"] = text[r.start : r.end]
            out.write(json.dumps(row, ensure_ascii=False).encode("utf-8") + b"\n")


def _redact(args: argparse.Namespace, out: IO[bytes]) -> None:
    vault_key = _vault_key(args)
    redactor = _redactor(args, _env_key(args.key_env, "pseudonym key"))
    session = redactor.session()
    if vault_key is not None and args.vault.exists():
        _read_vault(session, args.vault, vault_key)  # keep earlier runs' pseudonyms restorable
    operators = {"DEFAULT": {"type": "pseudonym"}} if args.pseudonym else None
    entities = _entities(args)
    vault = _VaultFile(args.vault) if vault_key is not None else None
    try:
        for name, f in _inputs(args.files):
            try:
                stream = redactor.redact_stream(
                    _chunks(f, name),
                    operators=operators,
                    session=session,
                    entities=entities,
                    score_threshold=args.threshold,
                    line_mode=args.line_mode,
                )
            except ValueError as e:
                raise CliError(BAD_CONFIG, str(e)) from None
            for piece in stream:
                out.write(piece)
                out.flush()
    finally:
        # Also when the run stops early (a missing input, `| head` closing the pipe): every
        # pseudonym already written stays restorable.
        if vault is not None and vault_key is not None:
            vault.commit(session.export_vault(vault_key))


def _restore(args: argparse.Namespace, out: IO[bytes]) -> None:
    vault_key = _vault_key(args)
    if vault_key is None:
        raise CliError(BAD_CONFIG, "restore needs --vault and --vault-key-env")
    session = Session()
    _read_vault(session, args.vault, vault_key)
    for name, f in _inputs(args.files):
        for piece in session.restore_stream(_chunks(f, name)):
            out.write(piece)
            out.flush()


def _show_warning(
    message: Warning | str,
    category: type[Warning],
    filename: str,
    lineno: int,
    file: IO[str] | None = None,
    line: str | None = None,
) -> None:
    sys.stderr.write(f"redacto: warning: {message}\n")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI; returns the exit code."""
    args = _parser().parse_args(argv)
    run = {"analyze": _analyze, "redact": _redact, "restore": _restore}[args.command]
    out = sys.stdout.buffer
    with warnings.catch_warnings():
        warnings.simplefilter("default")
        warnings.showwarning = _show_warning
        try:
            run(args, out)
        except CliError as e:
            sys.stderr.write(f"redacto: error: {e}\n")
            return e.code
        except BrokenPipeError:
            # The reader went away (`| head`): stop quietly, as other filters do.
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            return OK
        except OSError as e:
            if os.name == "nt" and e.errno == errno.EINVAL:
                return OK  # how Windows reports a closed pipe
            sys.stderr.write(f"redacto: error: output: {e.strerror or e}\n")
            return IO_ERROR
        except KeyboardInterrupt:
            return 130
    return OK


if __name__ == "__main__":
    sys.exit(main())
