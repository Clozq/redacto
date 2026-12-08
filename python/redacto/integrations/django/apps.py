"""App config: registers the `REDACTO` system checks."""

from django.apps import AppConfig
from django.core import checks


class RedactoConfig(AppConfig):  # type: ignore[misc]
    name = "redacto.integrations.django"
    label = "redacto"
    verbose_name = "redacto"

    def ready(self) -> None:
        from redacto.integrations.django.checks import check_settings

        checks.register(check_settings, checks.Tags.security)
