"""Flags values in code, tests and fixtures that don't look synthetic (D-09: no real PII).

Every value redacto's own detectors find in those files must sit in a reserved or test range:
emails on reserved domains, 555-01xx / UK drama / French fiction phone numbers, documented test
cards, the SSA advertising SSNs, documented example IBANs (or bank code TEST),
documentation/private IPs, and secrets that say FAKE or EXAMPLE.
"""

import ipaddress
import re
from collections.abc import Iterable
from pathlib import Path

import redacto

RESERVED_DOMAINS = {"example.com", "example.org", "example.net", "localhost"}
RESERVED_SUFFIXES = (".example", ".invalid", ".test", ".localhost")
TEST_CARDS = {
    "4111111111111111",
    "4242424242424242",
    "4012888888881881",
    "5555555555554444",
    "5105105105105100",
    "378282246310005",
    "371449635398431",
    "6011111111111117",
    "6011000990139424",
    "30569309025904",
    "3530111333300000",
}
EXAMPLE_IBANS = {
    "GB82WEST12345698765432",
    "DE89370400440532013000",
    "FR1420041010050500013M02606",
    "BE68539007547034",
}
DOC_NETWORKS = [
    ipaddress.ip_network(n)
    for n in [
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "2001:db8::/32",
        "::1/128",
        "fe80::/10",
    ]
]

# Code and tests too: detector tests hold most sample values (D-09 covers code, tests, fixtures).
FIXTURE_DIRS = ["crates", "bindings", "python", "tests", "examples", "bench", "docs"]
# Published pages at the top of the repo hold examples too.
ROOT_FILES = ["README.md", "BENCHMARK.md"]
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


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def is_synthetic(entity: str, value: str) -> bool:
    """True if `value` (detected as `entity`) is in a reserved or test range."""
    if entity == "EMAIL_ADDRESS":
        return is_reserved(value.rsplit("@", 1)[-1])
    if entity == "PHONE_NUMBER":
        d = _digits(value)
        # Ten digits are NANP only without a `+` (`+47` and eight digits is Norway).
        plus = value.lstrip().startswith("+")
        nanp = d[1:] if len(d) == 11 and d.startswith("1") else ("" if plus else d)
        # Ofcom drama ranges (UK) and ARCEP's fiction range 01 99 00 (France).
        uk_drama = d.startswith(("447700900", "442079460", "3319900"))
        return (len(nanp) == 10 and nanp[3:6] == "555" and nanp[6:8] == "01") or uk_drama
    if entity == "US_SSN":
        return _digits(value).startswith(("98765432", "666"))
    if entity == "CREDIT_CARD":
        d = _digits(value)
        return d in TEST_CARDS or d.startswith("4000000000")
    if entity == "IBAN_CODE":
        compact = value.replace(" ", "")
        return compact in EXAMPLE_IBANS or compact[4:8] == "TEST"
    if entity == "IP_ADDRESS":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(ip in n for n in DOC_NETWORKS if n.version == ip.version)
    # Secrets: API keys, JWTs, private keys, URL passwords must say they are fake.
    return any(word in value for word in ("FAKE", "fake", "Fake", "EXAMPLE"))


def fixture_files(root: Path) -> list[Path]:
    out: list[Path] = []
    for d in FIXTURE_DIRS:
        base = root / d
        if base.is_dir():
            out += [p for p in base.rglob("*") if p.is_file() and p.suffix in FIXTURE_SUFFIXES]
    out += [root / name for name in ROOT_FILES if (root / name).is_file()]
    return sorted(out)


def find_real_values(files: Iterable[Path]) -> list[str]:
    """Return `path:line: ENTITY value` for every non-synthetic value found."""
    hits: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for r in redacto.analyze(text):
            value = text[r.start : r.end]
            if not is_synthetic(r.entity_type, value):
                line = text.count("\n", 0, r.start) + 1
                hits.append(f"{path}:{line}: {r.entity_type} {value}")
    return hits
