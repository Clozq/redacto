# Example: a customers API that never shows PII to the wrong people

```sh
pip install 'redacto[drf]'
export REDACTO_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
cd examples/drf_project
python manage.py check          # reports a missing key or a bad REDACTO setting
python manage.py migrate --run-syncdb && python manage.py runserver
```

- `GET /api/customers/`: names and emails come back as stable pseudonyms; staff get raw values
  (`UNMASK_PERMISSION = IsAdminUser`). Saved data stays raw.
- `GET /api/export/`: every string in the nested report is redacted by the renderer.
- `POST /api/feedback/`: the middleware pseudonymizes the body before the view stores it.
- Log lines from the `customers` logger go through the `LOGGING` filter.
