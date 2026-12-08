"""Settings for the redacto DRF example. The key comes from the REDACTO_KEY environment variable."""

SECRET_KEY = "django-insecure-example-only"
DEBUG = True
ALLOWED_HOSTS = ["*"]
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "rest_framework",
    "redacto.integrations.django",
    "customers",
]
MIDDLEWARE = ["redacto.integrations.django.RedactoMiddleware"]
ROOT_URLCONF = "drf_project.urls"
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
USE_TZ = True

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework.authentication.BasicAuthentication"],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
}

REDACTO = {
    "OPERATORS": {"DEFAULT": {"type": "pseudonym"}},
    "KEY_ENV": "REDACTO_KEY",
    # Feedback text is pseudonymized before the view (and the database) ever sees it.
    "RULES": [{"path": "/api/feedback/", "methods": ["POST"], "response": False}],
    "UNMASK_PERMISSION": "rest_framework.permissions.IsAdminUser",
}

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {"pii": {"()": "redacto.integrations.django.RedactingFilter"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "filters": ["pii"]}},
    "loggers": {
        "customers": {"handlers": ["console"], "level": "INFO"},
        "django.request": {"handlers": ["console"], "level": "WARNING"},
    },
}
