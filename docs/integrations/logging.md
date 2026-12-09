# Logging

`RedactingFilter` scrubs PII and secrets from log records before any handler writes them.
Standard library only: no extra to install.

Attach it to handlers (a filter on a logger does not see records propagated from child loggers):

```python
import io
import logging

from redacto.integrations.logging import RedactingFilter

stream = io.StringIO()
handler = logging.StreamHandler(stream)
handler.addFilter(RedactingFilter())
log = logging.getLogger("app")
log.addHandler(handler)
log.setLevel(logging.INFO)

log.info("user %s signed in from %s", "jane@example.com", "203.0.113.7")
assert stream.getvalue() == "user <EMAIL_ADDRESS> signed in from <IP_ADDRESS>\n"
```

Or from `logging.config.dictConfig`, with pseudonyms and extra record fields:

```python
import logging.config

logging.config.dictConfig(
    {
        "version": 1,
        "filters": {
            "pii": {
                "()": "redacto.integrations.logging.RedactingFilter",
                "operators": {"DEFAULT": {"type": "pseudonym"}},
                "key_env": "REDACTO_KEY",  # the key never belongs in a logging config
                "fields": ["user", "payload"],  # `extra=` fields scrubbed too
            }
        },
        "handlers": {"console": {"class": "logging.StreamHandler", "filters": ["pii"]}},
        "root": {"handlers": ["console"], "level": "INFO"},
    }
)
```

The message is formatted first (arguments included), then scrubbed. Exceptions are rendered,
scrubbed into `exc_text`, and `exc_info` is removed, so no later formatter renders the raw
exception again (`exceptions=False` leaves them alone). Options: `config`, `redactor`,
`operators`, `key_env`, `fields`.
