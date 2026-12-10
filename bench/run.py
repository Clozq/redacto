"""Run the F11 benchmark: accuracy and speed for redacto and, optionally, its baselines.

    python bench/run.py --tools redacto --out target/bench/run.json          # `make bench`
    python bench/run.py --tools redacto,presidio,scrubadub \
        --out bench/results/latest.json                                      # `make bench-compare`

The corpus is generated from `--seed`/`--docs` (see corpus.py) and written to `--corpus`.
Accuracy uses every document. Each speed figure comes from a separate process, which gives a
clean peak-RSS reading. That process times whole passes over the documents until
`--min-seconds` have passed. Baselines:
- Presidio "regex-only": predefined pattern recognizers and a blank spaCy tokenizer, so no NER
  model is downloaded.
- scrubadub: the default `Scrubber`.
Baselines need `presidio-analyzer`, `spacy` and `scrubadub`; `make bench-compare` adds them for
that run only.
"""

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

if sys.platform != "win32":
    import resource

sys.path.insert(0, str(Path(__file__).resolve().parent))

import corpus  # noqa: E402
import score  # noqa: E402

KEY = "FAKE-bench-key"
PSEUDONYMS = {"DEFAULT": {"type": "pseudonym"}}
PRESIDIO_ENTITIES = [
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "US_SSN",
    "IBAN_CODE",
    "IP_ADDRESS",
]
SCRUBADUB_MAP = {
    "email": "EMAIL_ADDRESS",
    "phone": "PHONE_NUMBER",
    "credit_card": "CREDIT_CARD",
    "social_security_number": "US_SSN",
}
SUPPORTED = {
    "redacto": score.ENTITIES,
    "presidio": PRESIDIO_ENTITIES,
    "scrubadub": list(SCRUBADUB_MAP.values()),
}
PACKAGES = {
    "redacto": ["redacto"],
    "presidio": ["presidio-analyzer", "spacy"],
    "scrubadub": ["scrubadub"],
}
# Speed modes per tool: per-document analyze for every tool (the cross-tool comparison), plus
# redacto's redaction with pseudonyms, its 4-thread batch and one large text (a log file).
# The cross-tool rate is `shared`: every tool limited to the entities all of them report.
# `analyze` is each tool's default set (redacto: all 10; Presidio: every predefined pattern
# recognizer; scrubadub: its default detectors).
MODES = {
    "redacto": ["analyze", "shared", "redact", "batch4", "large"],
    "presidio": ["analyze", "shared"],
    "scrubadub": ["analyze", "shared"],
}

NOTES = [
    "The corpus is synthetic and written for this benchmark in formats redacto's built-in "
    "detectors target: redacto's scores show it covers those formats, not real-world recall.",
    "Every value is from a reserved or test range (the repo holds no real personal data). "
    "accuracy_unreserved leaves out UK drama "
    "numbers and SSN advertising-range values, which libphonenumber (Presidio, scrubadub) and "
    "python-stdnum (scrubadub) reject by design; with no SSN left, US_SSN is n/a there.",
    "Presidio regex-only: its predefined recognizers with a blank spaCy tokenizer, no NER model. "
    "Baselines are scored with only the shared entities enabled.",
    "scrubadub finds a card only when whitespace surrounds it (not after `=` or in a CSV field), "
    "which most of this corpus's cards are not.",
    "Speed is single-threaded, one call per document, unless the mode says otherwise. shared: "
    "every tool limited to the 6 (Presidio) or 4 (scrubadub) shared entities; analyze: each "
    "tool's default set; redact: pseudonyms, fresh session per pass; batch4: redact_batch on 4 "
    "threads; large: the whole corpus as one text. speed_ratio compares shared rates.",
]

Finder = Callable[[str], list[score.Span]]


def redacto_finder(shared: bool = False) -> Finder:
    import redacto

    only = PRESIDIO_ENTITIES if shared else None

    def find(text: str) -> list[score.Span]:
        return [(r.entity_type, r.start, r.end) for r in redacto.analyze(text, only)]

    return find


def presidio_finder(shared: bool = False) -> Finder:
    import spacy
    from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
    from presidio_analyzer.nlp_engine import SpacyNlpEngine

    nlp = SpacyNlpEngine()
    nlp.nlp = {"en": spacy.blank("en")}  # tokenizer only: no model download, no NER
    registry = RecognizerRegistry()
    registry.load_predefined_recognizers(nlp_engine=nlp, languages=["en"])
    for rec in list(registry.recognizers):
        if any(n in type(rec).__name__ for n in ("Spacy", "Stanza", "Transformers")):
            registry.remove_recognizer(rec.name)
    engine = AnalyzerEngine(registry=registry, nlp_engine=nlp, supported_languages=["en"])
    only = PRESIDIO_ENTITIES if shared else None

    def find(text: str) -> list[score.Span]:
        found = engine.analyze(text, language="en", entities=only)
        return [(r.entity_type, r.start, r.end) for r in found]

    return find


def scrubadub_finder(shared: bool = False) -> Finder:
    import scrubadub

    scrubber = scrubadub.Scrubber(detector_list=list(SCRUBADUB_MAP) if shared else None)

    def find(text: str) -> list[score.Span]:
        out: list[score.Span] = []
        for f in scrubber.iter_filth(text):
            for part in getattr(f, "filths", None) or [f]:
                entity = SCRUBADUB_MAP.get(part.type)
                if entity:
                    out.append((entity, part.beg, part.end))
        return out

    return find


FINDERS: dict[str, Callable[[bool], Finder]] = {
    "redacto": redacto_finder,
    "presidio": presidio_finder,
    "scrubadub": scrubadub_finder,
}


def load(path: Path) -> list[dict[str, object]]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def peak_rss_mb() -> float | None:
    """Peak resident memory of this process in MB; None on Windows, which has no getrusage."""
    if sys.platform != "win32":
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(peak / (1 << 20) if sys.platform == "darwin" else peak / 1024, 1)
    return None


def speed(tool: str, mode: str, texts: list[str], min_seconds: float) -> dict[str, float | None]:
    """Time whole passes over `texts` until `min_seconds`; MB/s over UTF-8 bytes."""
    size = sum(len(t.encode("utf-8")) for t in texts)
    if tool == "redacto":
        import redacto

        redactor = redacto.Redactor(key=KEY)
        large = "\n".join(texts)

        def redact() -> object:
            session = redactor.session()  # fresh each pass: no surrogate cached from the last
            return [redactor.redact(t, operators=PSEUDONYMS, session=session) for t in texts]

        runs: dict[str, Callable[[], object]] = {
            "analyze": lambda: [redactor.analyze(t) for t in texts],
            "shared": lambda: [redactor.analyze(t, PRESIDIO_ENTITIES) for t in texts],
            "redact": redact,
            "batch4": lambda: redactor.redact_batch(
                texts, operators=PSEUDONYMS, session=redactor.session(), threads=4
            ),
            "large": lambda: redactor.analyze(large),
        }
        run = runs[mode]
        size += len(texts) - 1 if mode == "large" else 0
    else:
        find = FINDERS[tool](mode == "shared")

        def run() -> object:
            return [find(t) for t in texts]

    run()  # warm up: imports, compiled patterns, caches
    passes = 0
    start = time.perf_counter()
    while True:
        run()
        passes += 1
        elapsed = time.perf_counter() - start
        if elapsed >= min_seconds:
            break
    return {
        "mb_per_s": float(f"{size * passes / elapsed / 1e6:.4g}"),
        "bytes": size * passes,
        "seconds": round(elapsed, 2),
        "peak_rss_mb": peak_rss_mb(),
    }


def machine() -> dict[str, object]:
    cpu = platform.processor() or platform.machine()
    try:
        if sys.platform == "darwin":
            cpu = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True
            ).stdout.strip()
        elif sys.platform.startswith("linux"):
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    system = f"macOS {platform.mac_ver()[0]}" if sys.platform == "darwin" else platform.platform()
    return {
        "cpu": cpu,
        "cpus": os.cpu_count(),
        "os": system,
        "arch": platform.machine(),
        "python": platform.python_version(),
    }


def fingerprint(m: dict[str, object]) -> str:
    """Same CPU, core count and architecture: speeds are comparable."""
    return f"{m['cpu']} / {m['cpus']} CPUs / {m['arch']}"


def versions(tool: str) -> dict[str, str]:
    out = {}
    for package in PACKAGES[tool]:
        try:
            out[package] = version(package)
        except PackageNotFoundError:
            out[package] = "missing"
    return out


def compare(tools: dict[str, dict[str, object]]) -> dict[str, object]:
    """The brief's rows: redacto vs Presidio regex-only on shared entities and per-doc MB/s."""
    if "presidio" not in tools:
        return {}
    ours, theirs = tools["redacto"], tools["presidio"]
    f1: dict[str, dict[str, float | None]] = {}
    unreserved: dict[str, dict[str, float | None]] = {}
    for e in PRESIDIO_ENTITIES:
        for out, key in ((f1, "accuracy"), (unreserved, "accuracy_unreserved")):
            a, b = (t[key][e]["overlap"] for t in (ours, theirs))  # type: ignore[index]
            out[e] = {"redacto": a and a["f1"], "presidio": b and b["f1"]}

    def rate(tool: dict[str, object], mode: str) -> float:
        return float(tool["speed"][mode]["mb_per_s"])  # type: ignore[index]

    return {
        "overlap_f1": f1,
        "overlap_f1_unreserved": unreserved,
        "speed_ratio": round(rate(ours, "shared") / rate(theirs, "shared"), 1),
        "speed_ratio_defaults": round(rate(ours, "analyze") / rate(theirs, "analyze"), 1),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--tools", default="redacto")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--docs", type=int, default=20000)
    p.add_argument("--corpus", type=Path, default=Path("target/bench/corpus.jsonl"))
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--sample-docs", type=int, default=2000, help="speed sample for baselines")
    p.add_argument("--min-seconds", type=float, default=3.0)
    p.add_argument("--speed", metavar="TOOL", help=argparse.SUPPRESS)  # internal: one speed run
    p.add_argument("--mode", help=argparse.SUPPRESS)
    args = p.parse_args(argv)

    if args.speed:
        texts = [str(d["text"]) for d in load(args.corpus)[: args.sample_docs]]
        timing = speed(args.speed, args.mode, texts, args.min_seconds)
        args.out.write_text(json.dumps(timing))
        return 0

    data = corpus.generate(args.seed, args.docs)
    args.corpus.parent.mkdir(parents=True, exist_ok=True)
    args.corpus.write_bytes(data)
    docs = load(args.corpus)
    texts = [str(d["text"]) for d in docs]
    gold = [[(str(e), int(s), int(t)) for e, s, t in d["spans"]] for d in docs]  # type: ignore[attr-defined]
    reserved = [[g[i] for i in d.get("reserved", [])] for g, d in zip(gold, docs, strict=True)]  # type: ignore[attr-defined]
    tools: dict[str, dict[str, object]] = {}
    for tool in args.tools.split(","):
        find = FINDERS[tool](tool != "redacto")  # baselines scored on what they share
        start = time.perf_counter()
        predicted = [find(t) for t in texts]
        took = time.perf_counter() - start
        sys.stderr.write(f"{tool}: accuracy pass {took:.1f}s\n")
        speeds = {}
        sample = len(docs) if tool == "redacto" else args.sample_docs
        for mode in MODES[tool]:
            tmp = args.out.with_name(f".speed-{tool}-{mode}.json")
            subprocess.run(
                [sys.executable, __file__, "--speed", tool, "--mode", mode,
                 "--corpus", str(args.corpus), "--sample-docs", str(sample),
                 "--min-seconds", str(args.min_seconds), "--out", str(tmp)],
                check=True,
            )  # fmt: skip
            speeds[mode] = json.loads(tmp.read_text())
            tmp.unlink()
            sys.stderr.write(f"{tool} {mode}: {speeds[mode]['mb_per_s']} MB/s\n")
        tools[tool] = {
            "versions": versions(tool),
            "supported": SUPPORTED[tool],
            "speed_sample_docs": sample,
            "accuracy": score.score(gold, predicted, SUPPORTED[tool]),
            "accuracy_unreserved": score.score(gold, predicted, SUPPORTED[tool], reserved),
            "speed": speeds,
        }
    m = machine()
    result = {
        "schema": 1,
        "generated": datetime.now(UTC).strftime("%Y-%m-%d"),
        "machine": m,
        "fingerprint": fingerprint(m),
        "corpus": {
            "seed": args.seed,
            "docs": args.docs,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        },
        "notes": NOTES,
        "tools": tools,
        "comparison": compare(tools),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    sys.stderr.write(f"wrote {args.out}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
