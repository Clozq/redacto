"""F08 T2/T3: stream a generated 1 GiB log through `redact_file`.

Checks peak memory (a child process's peak RSS stays under its baseline + 64 MiB) and that file
throughput is within 20% of one-shot in-memory `redact` on the same text. Run with
`make bench-stream` (release build). The generated file lives under `target/` and is deleted.
All values are synthetic (D-09).
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import redacto

MiB = 1 << 20
EXTRAS = [
    "user=jane.doe@example.com",
    "ip=203.0.113.42",
    "card=4111 1111 1111 1111",
    "phone=+1 212-555-0123",
    "key=AKIAIOSFODNN7EXAMPLE",
]


def block(size: int = MiB) -> str:
    """About 1 MiB of mixed log lines; one in four carries a synthetic value."""
    lines, total, state, n = [], 0, 0x2545F4914F6CDD1D, 0
    mask = (1 << 64) - 1
    while total < size:
        state ^= (state << 13) & mask
        state ^= state >> 7
        state ^= (state << 17) & mask
        n += 1
        extra = EXTRAS[state % 5] if state % 4 == 0 else 'msg="request handled ok"'
        line = (
            f"2026-12-08T10:{n % 60:02}:{(n // 60) % 60:02}.{n % 1000:03}Z INFO svc=orders "
            f"req_id={state:016x} path=/api/v2/orders/{state % 1_000_000} "
            f"status={[200, 201, 404, 500][state % 4]} dur={state % 900}ms {extra}\n"
        )
        lines.append(line)
        total += len(line)
    return "".join(lines)


CHILD = """
import json, resource, sys, time
import redacto
def rss():
    r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return r if sys.platform == "darwin" else r * 1024
redacto.redact("warm up jane@example.com")
base = rss()
t = time.perf_counter()
n = redacto.redact_file(sys.argv[1], sys.argv[2])
print(json.dumps({"base": base, "peak": rss(), "seconds": time.perf_counter() - t, "out": n}))
"""


def main() -> int:
    work = Path(os.environ.get("BENCH_DIR", "target/bench-stream"))
    work.mkdir(parents=True, exist_ok=True)
    text = block()
    memory_text = text * 64
    best = min(_timed(lambda: redacto.redact(memory_text)) for _ in range(2))
    memory_rate = len(memory_text.encode()) / best / MiB
    src = work / "generated.log"
    raw = text.encode()
    repeats = 1024
    try:
        with open(src, "wb") as f:
            for _ in range(repeats):
                f.write(raw)
        size = src.stat().st_size
        child = subprocess.run(
            [sys.executable, "-c", CHILD, str(src), os.devnull],
            check=True,
            capture_output=True,
            text=True,
        )
    finally:
        src.unlink(missing_ok=True)
    got = json.loads(child.stdout)
    file_rate = size / got["seconds"] / MiB
    grew = (got["peak"] - got["base"]) / MiB
    print(f"input {size / MiB:.0f} MiB; written {got['out'] / MiB:.0f} MiB")
    print(f"peak RSS growth {grew:.1f} MiB (limit 64)")
    print(f"file {file_rate:.0f} MiB/s vs in-memory {memory_rate:.0f} MiB/s (limit -20%)")
    ok = grew < 64 and file_rate >= 0.8 * memory_rate
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


def _timed(run: object) -> float:
    t = time.perf_counter()
    run()  # type: ignore[operator]
    return time.perf_counter() - t


if __name__ == "__main__":
    sys.exit(main())
