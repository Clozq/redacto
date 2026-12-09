"""F10 T2: Polars and pandas helpers keep nulls, index and names (synthetic values)."""

import math

import pytest
import redacto

KEY = "FAKE-frames-key"
PSEUDO = {"DEFAULT": {"type": "pseudonym"}}
VALUES = ["mail jane@example.com", None, "card 4111 1111 1111 1111", "", "nothing"]


def want(values: list[str | None]) -> list[str | None]:
    return [None if v is None else redacto.redact(v).text for v in values]


def test_polars_series_and_expression() -> None:
    pl = pytest.importorskip("polars")
    from redacto.integrations.polars import redact_expr, redact_series

    s = pl.Series("comment", VALUES, dtype=pl.String)
    out = redact_series(s)
    assert out.name == "comment" and out.dtype == pl.String
    assert out.to_list() == want(VALUES)
    df = pl.DataFrame({"id": [1, 2, 3, 4, 5], "comment": VALUES})
    done = df.with_columns(redact_expr("comment", operators=PSEUDO, key=KEY))
    assert done["id"].to_list() == [1, 2, 3, 4, 5]
    texts = done["comment"].to_list()
    assert texts[1] is None and "<EMAIL_ADDRESS_" in texts[0]
    session = redacto.Session(KEY)
    again = df.select(redact_expr(pl.col("comment"), operators=PSEUDO, session=session))
    assert again["comment"].to_list() == texts
    assert redact_series(pl.Series("e", [], dtype=pl.String)).to_list() == []
    with pytest.raises(TypeError, match="String series"):
        redact_series(pl.Series("n", [1, 2]))
    with pytest.raises(TypeError, match="Series"):
        redact_series(VALUES)


def test_pandas_series_keeps_index_name_and_missing() -> None:
    pd = pytest.importorskip("pandas")
    from redacto.integrations.pandas import redact_series

    s = pd.Series(VALUES, index=[10, 20, 30, 40, 50], name="comment")
    out = redact_series(s)
    assert list(out.index) == [10, 20, 30, 40, 50] and out.name == "comment"
    assert out.dtype == s.dtype and out.isna().tolist() == s.isna().tolist()
    present = [v for v in want(VALUES) if v is not None]
    assert out.dropna().tolist() == present  # missing stays missing, as the input marks it
    marks = ["mail jane@example.com", float("nan"), pd.NA, None]
    got = redact_series(pd.Series(marks, index=list("abcd"), dtype=object)).tolist()
    assert got[0] == "mail <EMAIL_ADDRESS>" and math.isnan(got[1])
    assert got[2] is pd.NA and got[3] is None  # object columns keep each missing marker
    typed = pd.Series(["mail jane@example.com", None], dtype="string")
    assert redact_series(typed).dtype == "string"
    cat = redact_series(pd.Series(["mail jane@example.com", "ok", None], dtype="category"))
    assert cat.tolist()[:2] == ["mail <EMAIL_ADDRESS>", "ok"] and cat.isna().tolist()[2]
    with pytest.raises(TypeError, match="position 1 \\(label 'b'\\) is int"):
        redact_series(pd.Series(["ok", 3], index=["a", "b"]))
