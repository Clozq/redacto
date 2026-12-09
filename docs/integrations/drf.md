# Django REST Framework

Redacted serializer fields and a mixin, a redacting renderer, and an unmask permission for
users allowed to see raw values. Output is redacted; input (validation, saving) never is.

```sh
pip install 'redacto[drf]'
```

Add `"redacto.integrations.django"` to `INSTALLED_APPS` (it reads the `REDACTO` setting, see
[Django](django.md)), then:

```python
from rest_framework import serializers

from redacto.integrations.drf import RedactingSerializerMixin


class CustomerSerializer(RedactingSerializerMixin, serializers.Serializer):
    name = serializers.CharField()
    email = serializers.CharField()
    notes = serializers.CharField()

    class Meta:
        # None: redact what the detectors find; "PERSON": the whole value is that entity;
        # a mapping: operators for this field.
        redact_fields = {
            "name": "PERSON",
            "email": None,
            "notes": {"DEFAULT": {"type": "mask", "masking_char": "*", "chars_to_mask": 4}},
        }


row = {"name": "Ada Quill", "email": "ada@example.com", "notes": "call +1 212-555-0142"}
data = CustomerSerializer(row).data
assert data["name"] == "<PERSON>" and data["email"] == "<EMAIL_ADDRESS>"
assert "212-555-0142" not in data["notes"]
```

`ModelSerializer` works the same way. `RedactedCharField` and `RedactedEmailField` redact one
field without the mixin; `RedactingJSONRenderer` redacts every string value of a response.

## Unmasking

Users who pass `REDACTO["UNMASK_PERMISSION"]` (a DRF permission class such as
`rest_framework.permissions.IsAdminUser`, a callable taking the request, or a dotted path) get
raw values from the fields, the mixin and the renderer. All surrogates in one response come
from one session, so a value gets the same pseudonym everywhere in it.

The browsable API's HTML forms show raw instance values: use the redacting serializer, not only
the renderer, and turn the browsable renderer off where that matters.
