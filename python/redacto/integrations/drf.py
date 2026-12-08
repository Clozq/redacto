"""Django REST Framework integration: redacted fields, a serializer mixin, a renderer, and an
unmask permission for users allowed to see raw values. Needs `pip install 'redacto[drf]'` and
`"redacto.integrations.django"` in `INSTALLED_APPS` (it reads the `REDACTO` setting).

::

    class CustomerSerializer(RedactingSerializerMixin, serializers.ModelSerializer):
        class Meta:
            model = Customer
            fields = ["id", "name", "email", "notes"]
            # None: redact what the detectors find; "PERSON": the whole value is a person's name;
            # a mapping: operators for this field.
            redact_fields = {
                "name": "PERSON",
                "email": None,
                "notes": {"DEFAULT": {"type": "mask"}},
            }

Output is redacted; input (validation, saving) never is. Users who pass
`REDACTO["UNMASK_PERMISSION"]` (for example `rest_framework.permissions.IsAdminUser`) get raw
values from fields, the mixin and the renderer. All surrogates in one response come from one
session, so a value gets the same pseudonym everywhere in it. Keyed operators set here need
`REDACTO["KEY_ENV"]` like any other (they refuse to run without a key).

The browsable API's HTML forms show raw instance values: use the redacting serializer, not only
the renderer, and turn the browsable renderer off where that matters.
"""

import json
from collections.abc import Mapping
from typing import Any

from redacto._optional import require
from redacto._web import Operators, redact_json

rest_framework = require("rest_framework", "drf")

from django.core.exceptions import ImproperlyConfigured  # noqa: E402
from rest_framework import serializers  # noqa: E402
from rest_framework.renderers import JSONRenderer  # noqa: E402
from rest_framework.utils.encoders import JSONEncoder as DRFEncoder  # noqa: E402

from redacto.integrations.django import (  # noqa: E402
    _NO_KEY,
    SettingsError,
    get_state,
    request_session,
)

__all__ = [
    "RedactedCharField",
    "RedactedEmailField",
    "RedactingJSONRenderer",
    "RedactingSerializerMixin",
    "can_unmask",
]

# What a field or `redact_fields` entry says: None (detect), an entity name (the whole value is
# one), or operators.
Spec = str | Operators | None


def can_unmask(request: Any, view: Any = None) -> bool:
    """Does this request pass `REDACTO["UNMASK_PERMISSION"]`? False without a request, without a
    configured permission, or if the check fails in any way (never unmask by accident)."""
    if request is None:
        return False
    try:
        check = get_state().unmask
        if check is None:
            return False
        if isinstance(check, type):
            return bool(check().has_permission(request, view))
        return bool(check(request))
    except Exception:  # noqa: BLE001 - a broken check means "no"
        return False


def _jsonable(value: Any) -> Any:
    """JSON types, as DRF's encoder makes them (querysets, sets, generators, lazy strings, bytes,
    IP addresses...): anything it would turn into a string is redacted, not rendered raw."""
    if isinstance(value, str):
        return value
    return json.loads(json.dumps(value, cls=DRFEncoder, ensure_ascii=False))


def _scrub_value(value: Any, request: Any, spec: Spec) -> Any:
    """Redact strings in `value` (nested too) for this request's session."""
    state = get_state()
    redactor = state.redactor
    if isinstance(spec, Mapping) and not state.keyed and redactor._needs_key(spec):
        raise SettingsError(_NO_KEY, "redacto.E002")  # a field's own keyed operators
    value = _jsonable(value)
    session = request_session(request) if request is not None else redactor.session()
    if isinstance(spec, str):
        entity = spec
        if entity not in redactor.entities:
            raise ImproperlyConfigured(f"redact entity {entity!r} is not known to the redactor")

        def scrub(text: str) -> str:
            spans = [(entity, 0, len(text), 1.0)] if text.strip() else None
            ops = state.operators
            return redactor.redact(text, operators=ops, session=session, extra_spans=spans).text
    else:
        ops = spec if spec is not None else state.operators

        def scrub(text: str) -> str:
            return redactor.redact(text, operators=ops, session=session).text

    return redact_json(value, scrub, None)


class _RedactedField:
    """Output-only redaction for a serializer field; `entity` or `operators` say how."""

    default_entity: str | None = None

    def __init__(
        self, *args: Any, entity: str | None = None, operators: Operators | None = None, **kw: Any
    ) -> None:
        if entity is not None and operators is not None:
            raise TypeError("pass entity or operators, not both")
        self.redact_spec: Spec = operators if operators is not None else entity
        if self.redact_spec is None:
            self.redact_spec = self.default_entity
        super().__init__(*args, **kw)

    def to_representation(self, value: Any) -> Any:
        out = super().to_representation(value)  # type: ignore[misc]
        context = self.context  # type: ignore[attr-defined]
        request = context.get("request")
        if out is None or can_unmask(request, context.get("view")):
            return out
        return _scrub_value(out, request, self.redact_spec)


class RedactedCharField(_RedactedField, serializers.CharField):  # type: ignore[misc]
    """A `CharField` whose output is redacted (detected values, or the whole value as
    `entity="PERSON"`, say). Input is stored as given."""


class RedactedEmailField(_RedactedField, serializers.EmailField):  # type: ignore[misc]
    """An `EmailField` whose output is redacted; the whole value counts as an email address."""

    default_entity = "EMAIL_ADDRESS"


class RedactingSerializerMixin:
    """Redacts `Meta.redact_fields` in output: a list of names, or names → None / entity name /
    operators. A name that is not a field of the serializer is an error, not a silent leak."""

    def to_representation(self, instance: Any) -> Any:
        data = super().to_representation(instance)  # type: ignore[misc]
        meta = getattr(self, "Meta", None)
        spec = getattr(meta, "redact_fields", None)
        if not spec:
            return data
        if isinstance(spec, str):
            raise ImproperlyConfigured("Meta.redact_fields must be a list or a dict, not a string")
        entries: Mapping[str, Spec] = (
            spec if isinstance(spec, Mapping) else dict.fromkeys(spec, None)
        )
        known = self.fields  # type: ignore[attr-defined]
        missing = [name for name in entries if name not in known]
        if missing:
            raise ImproperlyConfigured(
                f"{type(self).__name__}.Meta.redact_fields names unknown fields {missing}"
            )
        context = self.context  # type: ignore[attr-defined]
        request = context.get("request")
        if can_unmask(request, context.get("view")):
            return data
        for name, how in entries.items():
            if name in data and data[name] is not None:
                data[name] = _scrub_value(data[name], request, how)
        return data


class RedactingJSONRenderer(JSONRenderer):  # type: ignore[misc]
    """Renders JSON with every string value redacted (keys stay), nested values too, unless
    the request may unmask."""

    def render(
        self,
        data: Any,
        accepted_media_type: str | None = None,
        renderer_context: Mapping[str, Any] | None = None,
    ) -> bytes:
        request = (renderer_context or {}).get("request")
        if data is not None and not can_unmask(request, (renderer_context or {}).get("view")):
            data = _scrub_value(data, request, None)
        return super().render(data, accepted_media_type, renderer_context)  # type: ignore[no-any-return]
