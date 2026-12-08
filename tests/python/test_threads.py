"""F05 T4: one Redactor shared by 8 threads gives the single-threaded results."""

from concurrent.futures import ThreadPoolExecutor

import redacto

CONFIG = {
    "rules": [{"name": "c", "entity": "CUSTOMER_ID", "pattern": r"\bCUST-\d{6}\b"}],
    "dictionaries": [{"name": "s", "entity": "PERSON", "terms": ["Ada Lovelace", "Grace Hopper"]}],
    "operators": {"DEFAULT": {"type": "pseudonym"}, "CREDIT_CARD": {"type": "synthetic"}},
}


def _texts() -> list[str]:
    parts = [
        "Ada Lovelace <user{i}@example.com> CUST-{i:06d}",
        "card 4111 1111 1111 1111 from 203.0.113.{n} for Grace Hopper",
        "call +1 212-555-{line} or ssn 987-65-43{n:02d}",
    ]
    # 555-0100..0199: the NANP fiction range (D-09).
    return [parts[i % 3].format(i=i, n=i % 100, line=f"01{i % 100:02d}") for i in range(200)]


def test_eight_threads_match_one() -> None:
    redactor = redacto.Redactor(CONFIG, key="FAKE-thread-key")
    texts = _texts()
    expected = [redactor.redact(t) for t in texts]
    with ThreadPoolExecutor(max_workers=8) as pool:
        for _ in range(3):
            assert list(pool.map(redactor.redact, texts)) == expected
            found = list(pool.map(redactor.analyze, texts))
            assert found == [redactor.analyze(t) for t in texts]
