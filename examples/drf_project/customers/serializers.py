from redacto.integrations.drf import RedactingSerializerMixin
from rest_framework import serializers

from .models import Customer


class CustomerSerializer(RedactingSerializerMixin, serializers.ModelSerializer):
    class Meta:
        model = Customer
        fields = ["id", "name", "email", "notes"]
        # "PERSON": the whole name is a person's name (no NER needed); None: what detectors find.
        redact_fields = {"name": "PERSON", "email": None, "notes": None}
