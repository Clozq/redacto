import logging

from redacto.integrations.drf import RedactingJSONRenderer
from rest_framework import permissions, viewsets
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import Customer, Feedback
from .serializers import CustomerSerializer

log = logging.getLogger("customers")


class CustomerViewSet(viewsets.ModelViewSet):
    queryset = Customer.objects.order_by("id")
    serializer_class = CustomerSerializer
    permission_classes = [permissions.IsAuthenticated]

    def perform_create(self, serializer: CustomerSerializer) -> None:
        customer = serializer.save()
        log.info("created customer %s <%s>", customer.name, customer.email)


class ExportView(APIView):
    """A nested report; the renderer redacts every string in it."""

    renderer_classes = [RedactingJSONRenderer]
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        rows = [
            {"contact": {"email": c.email, "notes": c.notes}, "tags": [c.email]}
            for c in Customer.objects.order_by("id")
        ]
        return Response({"customers": rows, "count": len(rows)})


class FeedbackView(APIView):
    """The middleware pseudonymized the body before this view stores it."""

    permission_classes = [permissions.AllowAny]

    def post(self, request):
        feedback = Feedback.objects.create(text=request.data.get("text", ""))
        return Response({"stored": feedback.text}, status=201)
