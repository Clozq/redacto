# Django

One `REDACTO` setting, a middleware for request and response bodies, a logging filter and
system checks.

```sh
pip install 'redacto[django]'
```

In `settings.py`:

```python
INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "redacto.integrations.django",
]
MIDDLEWARE = ["redacto.integrations.django.RedactoMiddleware"]
REDACTO = {
    "OPERATORS": {"DEFAULT": {"type": "pseudonym"}},
    "KEY_ENV": "REDACTO_KEY",  # the key lives in the environment, never in settings
    "RULES": [{"path": "/api/support/*", "methods": ["POST"], "response": False}],
}
LOGGING = {
    "version": 1,
    "filters": {"pii": {"()": "redacto.integrations.django.RedactingFilter"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "filters": ["pii"]}},
    "root": {"handlers": ["console"], "level": "INFO"},
}
```

## Settings

- `CONFIG`: a YAML or JSON config file (rules, dictionaries, allow-list, operators), or a mapping.
- `OPERATORS`, `KEY_ENV`: how values are replaced, and where the key is.
- `RULES`: dicts with `path`, `methods`, `request`, `response`, `fields`, `operators`; default
  every route. `EXCLUDE`: path globs never touched. `MAX_BODY`: bytes (default 10 MiB).
- `UNMASK_PERMISSION`: who sees raw values in DRF output (see [DRF](drf.md)).
- `ALLOW_PROCESS_KEY`: development only. Keyed operators (pseudonym, hash, synthetic) need a key,
  or each worker would make different pseudonyms: `manage.py check` reports a missing key and the
  middleware refuses to start without one.

The view gets the redacted body; `request_session(request)` returns the request's session (to
restore a model's reply, for example).

## Limits

- Request bodies: JSON, text and bodies without a Content-Type are redacted; forms and uploads
  are not. Bigger than `MAX_BODY`: 413; compressed: 415; invalid JSON: 400; a charset that does
  not keep ASCII as ASCII (UTF-16 text, EBCDIC) or does not match the body: 415. Never passed on
  unredacted.
- Streamed responses are redacted one line (event) at a time: a value split across lines or
  events, as in LLM token streams, is not caught.
- Compressed responses are left alone: put `GZipMiddleware` before this middleware in
  `MIDDLEWARE`, so it compresses after redaction.
- Only bodies are scrubbed, not query strings, headers or what you store: use the DRF fields or
  `redacto.redact` for those.
- The logging filter uses the `REDACTO` setting's redactor, key and operators; its own options are
  `fields` (`extra` attributes to scrub) and `exceptions`. A mistake in `REDACTO` withholds log
  records until fixed (`manage.py check` reports it).
