"""pandas integration. Needs `pip install 'redacto[pandas]'`.

    from redacto.integrations.pandas import redact_series

    df["comment"] = redact_series(df["comment"], operators={"DEFAULT": {"type": "pseudonym"}})

Values go through `Redactor.redact_batch` (parallel, GIL released). Index, name and missing
values (None, NaN, NA) are kept; any other non-text value raises. Without `session=` each call
uses one new session for all its values.
"""

from typing import Any

from redacto._optional import require
from redacto._redactor import Redactor

pandas = require("pandas", "pandas")

_default: Redactor | None = None


def _redactor(redactor: Redactor | None) -> Redactor:
    global _default
    if redactor is not None:
        return redactor
    if _default is None:
        _default = Redactor()
    return _default


def redact_series(series: Any, *, redactor: Redactor | None = None, **options: Any) -> Any:
    """A new series with each text redacted; index, name, dtype family and missing values kept.
    `options` are `redact_batch`'s (operators, key, session, entities, score_threshold, threads)."""
    if not isinstance(series, pandas.Series):
        raise TypeError(f"redact_series takes a pandas Series, not {type(series).__name__}")
    values = series.tolist()
    missing = series.isna().tolist()
    present: list[int] = []
    for i, (value, gone) in enumerate(zip(values, missing, strict=True)):
        if gone:
            continue
        if not isinstance(value, str):
            label = series.index[i]
            raise TypeError(
                f"redact_series: value at position {i} (label {label!r}) is "
                f"{type(value).__name__}, not text"
            )
        present.append(i)
    results = _redactor(redactor).redact_batch([values[i] for i in present], **options)
    out = list(values)
    for i, r in zip(present, results, strict=True):
        out[i] = r.text
    dtype = series.dtype
    if isinstance(dtype, pandas.CategoricalDtype):
        # Redacted values are new strings, not old categories: keep the categories' own type.
        dtype = dtype.categories.dtype
    return pandas.Series(out, index=series.index, name=series.name, dtype=dtype)
