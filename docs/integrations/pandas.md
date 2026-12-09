# pandas

```sh
pip install 'redacto[pandas]'
```

```python
import pandas as pd

from redacto.integrations.pandas import redact_series

df = pd.DataFrame({"comment": ["mail jane@example.com", None, "all good"]}, index=[10, 20, 30])
df["comment"] = redact_series(df["comment"])
assert df["comment"].tolist()[0] == "mail <EMAIL_ADDRESS>"
assert df["comment"].isna().tolist() == [False, True, False]
assert df.index.tolist() == [10, 20, 30]
```

Values go through `Redactor.redact_batch` (parallel, GIL released). Index, name and missing
values (None, NaN, NA) are kept; any other non-text value raises and names its position.
Category columns keep the categories' own type. Options as for [Polars](polars.md).
