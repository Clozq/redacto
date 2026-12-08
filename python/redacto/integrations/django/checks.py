"""`manage.py check` for the `REDACTO` setting: a missing key or a bad config is an error."""

from typing import Any

from django.core.checks import CheckMessage, Error
from django.core.checks import Warning as CheckWarning

from redacto.integrations.django import SettingsError, _build, _user_settings

_HINT_KEY = (
    "Set REDACTO['KEY_ENV'] to the name of an environment variable holding a long random "
    "secret (python -c 'import secrets; print(secrets.token_hex(32))')."
)


def check_settings(app_configs: Any = None, **kwargs: Any) -> list[CheckMessage]:
    try:
        conf = _user_settings()
        state = _build(conf)
    except SettingsError as e:
        hint = _HINT_KEY if e.check_id in ("redacto.E001", "redacto.E002") else None
        return [Error(str(e), hint=hint, id=e.check_id)]
    if state.process_key:
        return [
            CheckWarning(
                "REDACTO runs keyed operators on a per-process key (ALLOW_PROCESS_KEY): "
                "pseudonyms differ between worker processes and restarts",
                hint=_HINT_KEY,
                id="redacto.W001",
            )
        ]
    return []
