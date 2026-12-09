# Polars

```sh
pip install 'redacto[polars]'
```

```python
import polars as pl

from redacto.integrations.polars import redact_expr, redact_series

df = pl.DataFrame({"id": [1, 2, 3], "comment": ["mail jane@example.com", None, "all good"]})
clean = df.with_columns(redact_expr("comment"))
assert clean["comment"].to_list() == ["mail <EMAIL_ADDRESS>", None, "all good"]

pseudonyms = redact_series(
    df["comment"], operators={"DEFAULT": {"type": "pseudonym"}}, key="FAKE-docs-key"
)
assert pseudonyms.name == "comment" and pseudonyms[1] is None
```

Values go through `Redactor.redact_batch`: parallel, with the GIL released. Nulls stay null; the
series keeps its name and length. Options are those of `redact` (`operators`, `key`, `entities`,
`score_threshold`), plus `redactor=` for a configured one and `session=` to share pseudonyms with
other calls (without it, each call uses one new session for all its values).
