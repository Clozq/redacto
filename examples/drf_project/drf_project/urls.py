from customers.views import CustomerViewSet, ExportView, FeedbackView
from django.urls import include, path
from rest_framework.routers import DefaultRouter

router = DefaultRouter()
router.register("customers", CustomerViewSet)

urlpatterns = [
    path("api/", include(router.urls)),
    path("api/export/", ExportView.as_view()),
    path("api/feedback/", FeedbackView.as_view()),
]
