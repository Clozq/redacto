"""Polars integration. Needs `pip install 'redacto[polars]'`.

    import polars as pl
    from redacto.integrations.polars import redact_expr, redact_series

    df = df.with_columns(redact_expr("comment", operators={"DEFAULT": {"type": "pseudonym"}}))
    clean = redact_series(df["comment"])

Values go through `Redactor.redact_batch` (parallel, GIL released); nulls stay null, and the
name and length of the series are kept. Pass `session=` to share pseudonyms with other calls;
without it each call uses one new session for all its values.
"""

from typing import Any

from redacto._optional import require
from redacto._redactor import Redactor

polars = require("polars", "polars")

_default: Redactor | None = None


def _redactor(redactor: Redactor | None) -> Redactor:
    global _default
    if redactor is not None:
        return redactor
    if _default is None:
        _default = Redactor()
    return _default


def redact_series(series: Any, *, redactor: Redactor | None = None, **options: Any) -> Any:
    """A new String series with each value redacted; nulls, name and length kept. `options` are
    `redact_batch`'s (operators, key, session, entities, score_threshold, threads)."""
    if not isinstance(series, polars.Series):
        raise TypeError(f"redact_series takes a polars Series, not {type(series).__name__}")
    if series.dtype != polars.String:
        raise TypeError(f"redact_series needs a String series; {series.name!r} is {series.dtype}")
    values = series.to_list()
    present = [i for i, v in enumerate(values) if v is not None]
    results = _redactor(redactor).redact_batch([values[i] for i in present], **options)
    out: list[str | None] = [None] * len(values)
    for i, r in zip(present, results, strict=True):
        out[i] = r.text
    return polars.Series(series.name, out, dtype=polars.String)


def redact_expr(expr: Any, *, redactor: Redactor | None = None, **options: Any) -> Any:
    """An expression redacting a String column (a name or an expression), for `select` and
    `with_columns`. The output column keeps the input's name."""
    if isinstance(expr, str):
        expr = polars.col(expr)
    if not isinstance(expr, polars.Expr):
        raise TypeError(f"redact_expr takes a column name or expression, not {type(expr).__name__}")
    return expr.map_batches(
        lambda s: redact_series(s, redactor=redactor, **options), return_dtype=polars.String
    )
