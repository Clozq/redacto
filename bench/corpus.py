"""Seeded, labelled synthetic corpus for the F11 benchmark.

    python bench/corpus.py --seed 42 --docs 20000 --out target/bench/corpus.jsonl

Each line is `{"kind": ..., "text": ..., "spans": [[entity, start, end], ...]}` with character
offsets, plus `"reserved": [i, ...]` (indexes into spans) when some values come from ranges that
real-world validators reject by design: UK drama numbers (libphonenumber) and the SSN advertising
range (python-stdnum). Scores are reported with and without them.

Documents are logs, chat messages, CSV rows and code with keys; around the values sit lookalike
negatives (Luhn-failing order ids, invalid octets, invalid SSNs, hashes, UUIDs,
timestamps, versions). Every value is synthetic by the repo's guard rules (D-09): reserved email
domains, fiction-range phones, test cards, TEST-bank IBANs, documentation IP ranges, and secrets
that say FAKE. Only the standard library is used, so the same seed gives the same bytes anywhere.
"""

import argparse
import hashlib
import json
import random
import string
import sys
from collections.abc import Callable
from pathlib import Path

ALNUM = string.ascii_letters + string.digits
UPPER_NUM = string.ascii_uppercase + string.digits
TEST_CARDS = [
    "4111111111111111",
    "4242424242424242",
    "4012888888881881",
    "5555555555554444",
    "5105105105105100",
    "378282246310005",
    "371449635398431",
    "6011111111111117",
]
# Reserved second-level domains only: other tools check TLDs, and `.test`/`.invalid` would fail
# them for a reason that never arises with real addresses.
DOMAINS = [
    "example.com",
    "example.org",
    "example.net",
    "mail.example.com",
    "support.example.org",
    "shop.example.net",
]
# Assigned NANP area codes: 555-01xx is fictional under any of them, and a random area code would
# often be unassigned, which libphonenumber rejects for a reason real numbers never have.
AREA_CODES = [
    *("212", "213", "202", "206", "214", "303", "305", "312", "404", "415"),
    *("503", "512", "602", "612", "617", "702", "713", "801", "919", "314"),
]
FIRST = ["zed", "ada", "kim", "noor", "lee", "sam", "rio", "ivo", "tess", "omar", "zoë", "joão"]
LAST = ["quill", "vane", "moss", "hart", "lark", "reed", "stone", "frost"]
WORDS = "please check the order status again tomorrow thanks for the quick reply".split()  # noqa: SIM905


class Doc:
    """Text built piece by piece; `value` pieces become gold spans."""

    def __init__(self, kind: str) -> None:
        self.kind = kind
        self.parts: list[str] = []
        self.spans: list[list[object]] = []
        self.reserved: list[int] = []
        self.size = 0

    def add(self, text: str) -> None:
        self.parts.append(text)
        self.size += len(text)

    def value(self, entity: str, text: str, inner: tuple[int, int] | None = None) -> None:
        """Add `text`; the gold span is all of it, or `text[inner[0]:inner[1]]`."""
        lo, hi = inner if inner else (0, len(text))
        if reserved_range(entity, text):
            self.reserved.append(len(self.spans))
        self.spans.append([entity, self.size + lo, self.size + hi])
        self.add(text)

    def line(self) -> dict[str, object]:
        out: dict[str, object] = {
            "kind": self.kind,
            "text": "".join(self.parts),
            "spans": self.spans,
        }
        if self.reserved:
            out["reserved"] = self.reserved
        return out


def reserved_range(entity: str, value: str) -> bool:
    """Synthetic ranges that libphonenumber or python-stdnum reject as not assignable."""
    return entity == "US_SSN" or (entity == "PHONE_NUMBER" and value.startswith("+44"))


class Gen:
    def __init__(self, seed: int) -> None:
        self.r = random.Random(seed)

    def pick(self, seq: list[str]) -> str:
        return seq[self.r.randrange(len(seq))]

    def chars(self, alphabet: str, n: int) -> str:
        return "".join(alphabet[self.r.randrange(len(alphabet))] for _ in range(n))

    # Values -------------------------------------------------------------------------------
    def email(self) -> str:
        sep = self.pick([".", "_", ""])
        local = f"{self.pick(FIRST)}{sep}{self.pick(LAST)}".replace("ë", "e").replace("ã", "a")
        if self.r.random() < 0.3:
            local += str(self.r.randrange(1, 999))
        if self.r.random() < 0.1:
            local += "+" + self.pick(["news", "billing", "x"])
        return f"{local}@{self.pick(DOMAINS)}"

    def phone(self) -> str:
        line = f"01{self.r.randrange(100):02d}"
        area = self.pick(AREA_CODES)
        style = self.r.randrange(8)
        if style == 0:
            return f"({area}) 555-{line}"
        if style == 1:
            return f"{area}-555-{line}"
        if style == 2:
            return f"{area}.555.{line}"
        if style == 3:
            return f"+1 {area}-555-{line}"
        if style == 4:
            return f"+1 ({area}) 555-{line}"
        if style == 5:
            return f"1-{area}-555-{line}"
        if style == 6:
            return f"+44 7700 900{self.r.randrange(1000):03d}"
        return "+44 20 " + f"7946 0{self.r.randrange(1000):03d}"  # split: the guard reads source

    def card(self) -> str:
        if self.r.random() < 0.5:
            digits = self.pick(TEST_CARDS)
        else:
            body = "4000000000" + self.chars(string.digits, 5)
            digits = body + luhn_digit(body)
        style = self.r.randrange(3)
        if len(digits) == 15:  # Amex groups 4-6-5
            groups = [digits[:4], digits[4:10], digits[10:]]
        else:
            groups = [digits[i : i + 4] for i in range(0, 16, 4)]
        return ["".join(groups), " ".join(groups), "-".join(groups)][style]

    def ssn(self) -> str:
        return f"987-65-432{self.r.randrange(10)}"

    def iban(self) -> str:
        country, bban = (
            ("GB", "TEST" + self.chars(string.digits, 14))
            if self.r.random() < 0.5
            else ("NL", "TEST" + self.chars(string.digits, 10))
        )
        compact = country + iban_check(country, bban) + bban
        if self.r.random() < 0.5:
            return " ".join(compact[i : i + 4] for i in range(0, len(compact), 4))
        return compact

    def ip(self) -> str:
        if self.r.random() < 0.75:
            net = self.pick(["192.0.2", "198.51.100", "203.0.113"])
            return f"{net}.{self.r.randrange(1, 255)}"
        groups = [f"{self.r.randrange(1, 0xFFFF):x}" for _ in range(self.r.randrange(1, 4))]
        if self.r.random() < 0.5:
            return "2001:db8::" + ":".join(groups)
        full = groups + [f"{self.r.randrange(0xFFFF):x}" for _ in range(6 - len(groups))]
        return "2001:db8:" + ":".join(full)

    def aws_key(self) -> str:
        return "AKIA" + "FAKE" + self.chars(UPPER_NUM, 12)

    def aws_secret(self) -> str:
        return "FAKE" + self.chars(ALNUM + "/+", 36)

    def github(self) -> str:
        return "ghp_" + "FAKE" + self.chars(ALNUM, 32)

    def stripe(self) -> str:
        return "sk_test_" + "FAKE" + self.chars(ALNUM, 20)

    def openai(self) -> str:
        return "sk-" + "FAKE" + self.chars(ALNUM, 44)

    def google(self) -> str:
        return "AIza" + "FAKE" + self.chars(ALNUM + "_-", 31)

    def jwt(self) -> str:
        # Header and payload ({"sub":"FAKE"}) kept apart so this source holds no whole token.
        head, payload = "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJGQUtFIn0"
        return ".".join([head, payload, "FAKE" + self.chars(ALNUM + "_-", 39)])

    def private_key(self) -> str:
        body = "\n".join(
            "FAKE" + self.chars(ALNUM + "+/", 60) for _ in range(self.r.randrange(2, 6))
        )
        label = "PRIVATE KEY-----"  # kept apart so this source holds no whole block
        return f"-----BEGIN {label}\n{body}\n-----END {label}"

    # Lookalike negatives -----------------------------------------------------------------
    def order_id(self) -> str:
        body = "4" + self.chars(string.digits, 14)
        bad = str((int(luhn_digit(body)) + 1 + self.r.randrange(9)) % 10)
        return body + bad

    def negative(self) -> str:
        n = self.r.randrange
        pick = n(8)
        if pick == 0:
            return f"order #{self.order_id()}"
        if pick == 1:
            return f"build {n(10, 99)}.0.{n(19000, 19999)}.{n(300, 999)}"
        if pick == 2:
            return f"ref {self.r.randrange(100, 899):03d}-00-{self.r.randrange(1000, 9999)}"
        if pick == 3:
            return f"commit {self.chars('0123456789abcdef', 40)}"
        if pick == 4:
            h = self.chars("0123456789abcdef", 32)
            return f"id {h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
        if pick == 5:
            return f"at 2026-{n(1, 13):02d}-{n(1, 29):02d} 10:{n(60):02d}:00"
        if pick == 6:
            return f"v{self.r.randrange(1, 9)}.{self.r.randrange(30)}.{self.r.randrange(30)}"
        return f"total {self.r.randrange(10, 9999)}.{self.r.randrange(100):02d} USD"

    # Documents -----------------------------------------------------------------------------
    VALUES: dict[str, str] = {
        "EMAIL_ADDRESS": "email",
        "PHONE_NUMBER": "phone",
        "CREDIT_CARD": "card",
        "US_SSN": "ssn",
        "IBAN_CODE": "iban",
        "IP_ADDRESS": "ip",
    }

    def any_value(self) -> tuple[str, str]:
        entity = self.pick(list(self.VALUES))
        make: Callable[[], str] = getattr(self, self.VALUES[entity])
        return entity, make()

    def log(self) -> Doc:
        d = Doc("log")
        d.add(
            f"2026-12-08T{self.r.randrange(24):02d}:{self.r.randrange(60):02d}:00Z INFO svc=orders "
        )
        for _ in range(self.r.randrange(1, 4)):
            if self.r.random() < 0.6:
                entity, value = self.any_value()
                d.add(f"{self.pick(['user', 'from', 'to', 'client', 'ip'])}=")
                d.value(entity, value)
                d.add(" ")
            else:
                d.add(self.negative() + " ")
        d.add(
            f'status={self.pick(["200", "404", "500"])} msg="{self.pick(WORDS)} {self.pick(WORDS)}"'
        )
        return d

    def chat(self) -> Doc:
        d = Doc("chat")
        d.add(f"{self.pick(FIRST).capitalize()}: hi, ")
        for _ in range(self.r.randrange(1, 3)):
            entity, value = self.any_value()
            d.add(self.pick(["you can reach me at ", "my details: ", "use ", "it is "]))
            d.value(entity, value)
            d.add(self.pick([". ", ", thanks. ", " ok? "]))
        if self.r.random() < 0.5:
            d.add(f"Also {self.negative()}.")
        return d

    def csv(self) -> Doc:
        d = Doc("csv")
        name = f"{self.pick(FIRST).capitalize()} {self.pick(LAST).capitalize()}"
        d.add(f"{self.r.randrange(1, 99999)},{name},")
        d.value("EMAIL_ADDRESS", self.email())
        d.add(",")
        d.value("PHONE_NUMBER", self.phone())
        d.add(",")
        if self.r.random() < 0.5:
            d.value("CREDIT_CARD", self.card())
        else:
            d.value("IBAN_CODE", self.iban())
        d.add(f",{self.order_id()},{self.r.randrange(1, 500)}.{self.r.randrange(100):02d}")
        return d

    def code(self) -> Doc:
        d = Doc("code")
        pick = self.r.randrange(8)
        if pick == 0:
            d.add('AWS_ACCESS_KEY_ID = "')
            d.value("API_KEY", self.aws_key())
            d.add('"\naws_secret_access_key = "')
            d.value("API_KEY", self.aws_secret())
            d.add('"')
        elif pick == 1:
            d.add("GITHUB_TOKEN=")
            d.value("API_KEY", self.github())
        elif pick == 2:
            d.add('stripe.api_key = "')
            d.value("API_KEY", self.stripe())
            d.add('"  # rotate monthly')
        elif pick == 3:
            d.add("OPENAI_API_KEY=")
            d.value("API_KEY", self.openai())
        elif pick == 4:
            d.add('maps_key: "')
            d.value("API_KEY", self.google())
            d.add('"')
        elif pick == 5:
            d.add("Authorization: Bearer ")
            d.value("JWT", self.jwt())
        elif pick == 6:
            user = self.pick(["app", "svc", "admin"])
            secret = "FAKE" + self.chars(ALNUM, 10)
            url = "postgres://" + ":".join([user, secret]) + "@db.example.com:5432/app"
            start = len("postgres://")
            d.add("DATABASE_URL=")
            d.value("URL_CREDENTIALS", url, (start, start + len(user) + 1 + len(secret)))
        else:
            d.add("key = '''\n")
            d.value("PRIVATE_KEY", self.private_key())
            d.add("\n'''")
        d.add(f"\n# {self.negative()}")
        return d

    def doc(self) -> Doc:
        return self.pick_doc()()

    def pick_doc(self) -> Callable[[], Doc]:
        return [self.log, self.log, self.chat, self.csv, self.code][self.r.randrange(5)]


def luhn_digit(body: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(body)):
        n = int(ch)
        if i % 2 == 0:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return str((10 - total % 10) % 10)


def iban_check(country: str, bban: str) -> str:
    moved = bban + country + "00"
    number = int("".join(str(int(c, 36)) for c in moved))
    return f"{98 - number % 97:02d}"


def generate(seed: int, docs: int) -> bytes:
    gen = Gen(seed)
    lines = [json.dumps(gen.doc().line(), ensure_ascii=False) for _ in range(docs)]
    return ("\n".join(lines) + "\n").encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--docs", type=int, default=20000)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args(argv)
    data = generate(args.seed, args.docs)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(data)
    sys.stdout.write(f"{args.out} {len(data)} bytes sha256 {hashlib.sha256(data).hexdigest()}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
