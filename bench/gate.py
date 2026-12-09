"""`make bench` gate: compare a fresh redacto run with the committed results.

    python bench/gate.py --committed bench/results/latest.json --run target/bench/run.json

Fails (exit 1, one line per broken gate) unless:
- the corpus hash matches the committed one (same seed and size give the same bytes);
- redacto's strict precision and recall are at least --min-pr for every built-in entity;
- on the same machine, redacto's analyze, redact (pseudonyms) and batch4 MB/s are each within
  --tolerance of the committed figures; on a different machine analyze must be at least --floor
  MB/s instead (this corpus holds a value every ~100 bytes; the 200 MB/s mixed-log floor is
  `make bench-smoke`'s);
- the committed comparison meets the brief: redacto's overlap F1 at least Presidio regex-only's
  on every shared entity, and per-document MB/s at least --min-ratio times Presidio's.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def check(
    committed: dict[str, Any],
    run: dict[str, Any],
    min_pr: float = 0.98,
    tolerance: float = 0.15,
    floor: float = 25.0,
    min_ratio: float = 50.0,
) -> list[str]:
    """Every broken gate as a message; empty when all pass."""
    errors = []
    if run["corpus"]["sha256"] != committed["corpus"]["sha256"]:
        errors.append(
            f"corpus hash {run['corpus']['sha256'][:12]} != committed "
            f"{committed['corpus']['sha256'][:12]} (generator changed: rerun make bench-compare)"
        )
    ours = run["tools"]["redacto"]
    for entity, s in ours["accuracy"].items():
        strict = s["strict"]
        for metric in ("precision", "recall"):
            if strict[metric] < min_pr:
                errors.append(f"{entity} strict {metric} {strict[metric]} < {min_pr}")
    rate = ours["speed"]["analyze"]["mb_per_s"]
    if run["fingerprint"] == committed["fingerprint"]:
        for mode in ("analyze", "redact", "batch4"):
            now = ours["speed"][mode]["mb_per_s"]
            base = committed["tools"]["redacto"]["speed"][mode]["mb_per_s"]
            if now < base * (1 - tolerance):
                errors.append(
                    f"{mode} {now} MB/s is more than {tolerance:.0%} below committed {base} MB/s"
                )
    elif rate < floor:
        errors.append(f"analyze {rate} MB/s < {floor} MB/s (different machine from committed)")
    comparison = committed.get("comparison") or {}
    if not comparison:
        errors.append("committed results have no Presidio comparison (run make bench-compare)")
    else:
        for entity, f1 in comparison["overlap_f1"].items():
            if f1["redacto"] < f1["presidio"]:
                errors.append(
                    f"{entity} overlap F1 {f1['redacto']} < Presidio {f1['presidio']} (committed)"
                )
        if comparison["speed_ratio"] < min_ratio:
            errors.append(f"speed {comparison['speed_ratio']}x Presidio < {min_ratio}x (committed)")
    return errors


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--committed", type=Path, default=Path("bench/results/latest.json"))
    p.add_argument("--run", type=Path, required=True)
    p.add_argument("--min-pr", type=float, default=0.98)
    p.add_argument("--tolerance", type=float, default=0.15)
    p.add_argument("--floor", type=float, default=25.0)
    p.add_argument("--min-ratio", type=float, default=50.0)
    args = p.parse_args(argv)
    committed = json.loads(args.committed.read_text())
    run = json.loads(args.run.read_text())
    errors = check(committed, run, args.min_pr, args.tolerance, args.floor, args.min_ratio)
    for e in errors:
        sys.stdout.write(f"FAIL {e}\n")
    if not errors:
        ours = run["tools"]["redacto"]
        worst = min(
            min(s["strict"]["precision"], s["strict"]["recall"]) for s in ours["accuracy"].values()
        )
        sys.stdout.write(
            f"bench ok: worst strict P/R {worst}, analyze {ours['speed']['analyze']['mb_per_s']}"
            f" MB/s, committed {committed['comparison']['speed_ratio']}x Presidio\n"
        )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
