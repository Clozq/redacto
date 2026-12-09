"""Per-entity precision, recall and F1 for the F11 benchmark.

Gold and predictions are `(entity, start, end)` character spans per document. Strict counts a
prediction only when entity and span match exactly; overlap counts it when the entity matches and
the spans share at least one character (tools differ in where a value starts and ends). Entities a
tool cannot detect score `None` ("n/a"), not zero; predictions of entities outside the benchmark's
set are ignored.
"""

from collections.abc import Iterable, Sequence

Span = tuple[str, int, int]
ENTITIES = [
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "US_SSN",
    "IBAN_CODE",
    "IP_ADDRESS",
    "API_KEY",
    "JWT",
    "PRIVATE_KEY",
    "URL_CREDENTIALS",
]


def _prf(tp_pred: int, n_pred: int, tp_gold: int, n_gold: int) -> dict[str, float | int]:
    p = tp_pred / n_pred if n_pred else 1.0
    r = tp_gold / n_gold if n_gold else 1.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {
        "precision": round(p, 4),
        "recall": round(r, 4),
        "f1": round(f1, 4),
        "gold": n_gold,
        "predicted": n_pred,
    }


def _overlaps(a: Span, b: Span) -> bool:
    return a[0] == b[0] and a[1] < b[2] and b[1] < a[2]


def _matches(g: list[Span], p: list[Span], strict: bool) -> int:
    """Pairs of one gold span and one prediction, each used at most once."""
    if strict:
        return len(set(g) & set(p))
    used = [False] * len(g)
    n = 0
    for s in sorted(set(p), key=lambda x: (x[1], x[2])):
        for j, t in enumerate(g):
            if not used[j] and _overlaps(s, t):
                used[j] = True
                n += 1
                break
    return n


def score(
    gold: Sequence[Iterable[Span]],
    predicted: Sequence[Iterable[Span]],
    supported: Iterable[str],
    skip: Sequence[Iterable[Span]] | None = None,
) -> dict[str, dict[str, dict[str, float | int] | None]]:
    """`{entity: {"strict": {...}, "overlap": {...}}}`; both `None` for unsupported entities.

    Gold spans and predictions are matched one to one (a duplicate or a fragment of a value
    counts once; one wide prediction recalls one value). `skip` (per document) leaves those gold
    spans out, with any prediction overlapping one: an entity with nothing left to score (no
    gold, no prediction) is `None`.
    """
    if len(gold) != len(predicted):
        raise ValueError(f"{len(gold)} gold documents but {len(predicted)} predicted")
    if skip is not None:
        gold, predicted = _without(gold, predicted, skip)
    can = set(supported)
    # Per entity: strict matches, overlap matches, predictions, gold spans.
    counts = {e: [0, 0, 0, 0] for e in ENTITIES}
    for gold_doc, pred_doc in zip(gold, predicted, strict=True):
        for e, c in counts.items():
            g = sorted({s for s in gold_doc if s[0] == e}, key=lambda x: (x[1], x[2]))
            p = list({s for s in pred_doc if s[0] == e})
            if not g and not p:
                continue
            c[0] += _matches(g, p, strict=True)
            c[1] += _matches(g, p, strict=False)
            c[2] += len(p)
            c[3] += len(g)
    out: dict[str, dict[str, dict[str, float | int] | None]] = {}
    for e, (strict, overlap, n_pred, n_gold) in counts.items():
        if e not in can or (skip is not None and n_gold == 0 and n_pred == 0):
            out[e] = {"strict": None, "overlap": None}
            continue
        out[e] = {
            "strict": _prf(strict, n_pred, strict, n_gold),
            "overlap": _prf(overlap, n_pred, overlap, n_gold),
        }
    return out


def _without(
    gold: Sequence[Iterable[Span]],
    predicted: Sequence[Iterable[Span]],
    skip: Sequence[Iterable[Span]],
) -> tuple[list[list[Span]], list[list[Span]]]:
    kept_gold, kept_pred = [], []
    for g, p, k in zip(gold, predicted, skip, strict=True):
        out = list(k)
        kept_gold.append([s for s in g if s not in out])
        kept_pred.append([s for s in p if not any(_overlaps(s, t) for t in out)])
    return kept_gold, kept_pred
