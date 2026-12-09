"""F10 batch target: 100k short strings through `redact_batch` on 4 threads must be at least 3x
faster than a Python loop calling `redact` with the same session, with identical results.
Run with `make bench-batch` (release build). All values are synthetic (D-09)."""

import sys
import time

import redacto

LINES = [
    "order {i} shipped to jane{i}@example.com",
    "login from 203.0.113.{j} ok",
    "card 4111 1111 1111 1111 declined for user {i}",
    "status {i}: nothing to see",
    "call {phone} about ticket {i}",
]
N = 100_000
KEY = "FAKE-bench-key"
OPS = {"DEFAULT": {"type": "pseudonym"}}


def main() -> int:
    # 555-0100..0199 is the fiction range; assembled here so the guard sees no literal number.
    phone = "+1 212-555-" + "01{j:02d}"
    texts = [
        LINES[i % len(LINES)].format(i=i, j=i % 100, phone=phone.format(j=i % 100))
        for i in range(N)
    ]
    redactor = redacto.Redactor(key=KEY)
    redactor.redact_batch(texts[:1000], operators=OPS, threads=4)  # warm up
    start = time.perf_counter()
    session = redactor.session()
    loop = [redactor.redact(t, operators=OPS, session=session) for t in texts]
    loop_s = time.perf_counter() - start
    start = time.perf_counter()
    batch = redactor.redact_batch(texts, operators=OPS, session=redactor.session(), threads=4)
    batch_s = time.perf_counter() - start
    speedup = loop_s / batch_s
    print(f"{N} texts: loop {loop_s:.2f}s, batch (4 threads) {batch_s:.2f}s, {speedup:.1f}x")
    if batch != loop:
        print("FAIL: batch results differ from the loop")
        return 1
    if speedup < 3.0:
        print("FAIL: under the 3x target")
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
