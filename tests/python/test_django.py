"""F07: Django settings, checks, middleware and logging; DRF fields, mixin, renderer (T1-T5).

Django is configured once per process, from the example project's settings; tests that need
other settings use `override_settings` (the shared redactor is rebuilt when REDACTO changes).
"""

import asyncio
import io
import json
import logging
import os
import sys
import warnings
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("django")
pytest.importorskip("rest_framework")

ROOT = Path(__file__).resolve().parents[2]
KEY = "test-key-not-secret"
EMAIL = "jane@example.com"
OTHER = "omar@example.org"
PNG = b"\x89PNG\r\n\x1a\n" + EMAIL.encode() + b"\x00\xff"

os.environ["REDACTO_KEY"] = KEY
os.environ["DJANGO_SETTINGS_MODULE"] = "drf_project.settings"
sys.path.insert(0, str(ROOT / "examples" / "drf_project"))

import django  # noqa: E402

django.setup()

from django.contrib.auth.models import User  # noqa: E402
from django.core import checks  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.core.management.base import SystemCheckError  # noqa: E402
from django.http import HttpRequest, HttpResponse, JsonResponse, StreamingHttpResponse  # noqa: E402
from django.test import AsyncClient, Client, override_settings  # noqa: E402
from django.urls import path  # noqa: E402
from redacto.integrations.django import (  # noqa: E402
    RedactingFilter,
    SettingsError,
    get_redactor,
)
from redacto.integrations.drf import (  # noqa: E402
    RedactedCharField,
    RedactedEmailField,
    RedactingJSONRenderer,
    RedactingSerializerMixin,
    can_unmask,
)
from rest_framework import serializers  # noqa: E402
from rest_framework.test import APIClient, APIRequestFactory  # noqa: E402

call_command("migrate", run_syncdb=True, verbosity=0)

from customers.models import Customer, Feedback  # noqa: E402

PSEUDO = {"DEFAULT": {"type": "pseudonym"}}
BASE = {"OPERATORS": PSEUDO, "KEY_ENV": "REDACTO_KEY"}


@pytest.fixture(scope="module")
def users() -> tuple[Any, Any]:
    normal, _ = User.objects.get_or_create(username="normal-user")
    staff, _ = User.objects.get_or_create(username="staff-user", defaults={"is_staff": True})
    return normal, staff


@pytest.fixture
def customers() -> Iterator[None]:
    Customer.objects.create(name="Ada Quill", email=EMAIL, notes=f"cc {OTHER}")
    Customer.objects.create(name="John Roe", email=EMAIL, notes="")
    yield
    Customer.objects.all().delete()


def api(user: Any) -> APIClient:
    client = APIClient()
    client.force_authenticate(user)
    return client


# --- T1: serializer mixin, unmask ------------------------------------------------------------


def test_t1_redact_fields_pseudonyms_for_users_raw_for_staff(
    users: tuple[Any, Any], customers: None
) -> None:
    normal, staff = users
    rows = api(normal).get("/api/customers/").json()
    assert rows[0]["name"].startswith("<PERSON_") and rows[0]["name"] != rows[1]["name"]
    assert rows[0]["email"].startswith("<EMAIL_ADDRESS_")
    assert rows[0]["email"] == rows[1]["email"]  # one value, one surrogate across the list
    assert rows[0]["notes"].startswith("cc <EMAIL_ADDRESS_")
    assert EMAIL not in json.dumps(rows) and "Ada" not in json.dumps(rows)
    raw = api(staff).get("/api/customers/").json()
    assert raw[0]["name"] == "Ada Quill" and raw[0]["email"] == EMAIL


def test_t1_input_is_stored_raw_and_pseudonyms_are_stable_across_requests(
    users: tuple[Any, Any], customers: None
) -> None:
    normal, _ = users
    made = api(normal).post(
        "/api/customers/", {"name": "Mary Major", "email": OTHER}, format="json"
    )
    assert made.status_code == 201
    assert Customer.objects.get(name="Mary Major").email == OTHER  # saved raw
    again = api(normal).get(f"/api/customers/{made.json()['id']}/").json()
    assert again["email"] == made.json()["email"]  # keyed: same pseudonym in every request


def test_t1_unknown_redact_field_and_broken_permission_fail_closed(users: tuple[Any, Any]) -> None:
    class Bad(RedactingSerializerMixin, serializers.Serializer):  # type: ignore[misc]
        email = serializers.CharField()

        class Meta:
            redact_fields = ["emial"]

    with pytest.raises(Exception, match="emial"):
        _ = Bad({"email": EMAIL}).data
    request = APIRequestFactory().get("/")
    request.user = users[1]
    with override_settings(REDACTO={**BASE, "UNMASK_PERMISSION": "no.such.Permission"}):
        assert can_unmask(request) is False  # and `check` reports it (T4)
    with override_settings(REDACTO={**BASE, "UNMASK_PERMISSION": lambda r: r.user.is_staff}):
        assert can_unmask(request) is True
    assert can_unmask(None) is False


# --- T2: renderer and fields -----------------------------------------------------------------


def test_t2_renderer_scrubs_every_nested_string(users: tuple[Any, Any], customers: None) -> None:
    normal, staff = users
    body = api(normal).get("/api/export/").json()
    assert body["count"] == 2
    first = body["customers"][0]
    assert first["contact"]["email"].startswith("<EMAIL_ADDRESS_")
    assert first["tags"] == [first["contact"]["email"]]
    assert first["contact"]["notes"].startswith("cc <EMAIL_ADDRESS_")
    assert EMAIL not in json.dumps(body) and OTHER not in json.dumps(body)
    assert api(staff).get("/api/export/").json()["customers"][0]["tags"] == [EMAIL]
    rendered = RedactingJSONRenderer().render({"a": [{"b": (EMAIL,)}]}, renderer_context={})
    assert EMAIL.encode() not in rendered


def test_t2_fields_redact_output_only() -> None:
    class Contact(serializers.Serializer):  # type: ignore[misc]
        name = RedactedCharField(entity="PERSON")
        email = RedactedEmailField()
        note = RedactedCharField(operators={"DEFAULT": {"type": "redact"}}, required=False)

    data = {"name": "Ada Quill", "email": EMAIL, "note": f"mail {OTHER}"}
    s = Contact(data=data)
    assert s.is_valid(), s.errors
    assert s.validated_data == data  # input untouched
    out = Contact(data).data
    assert out["name"].startswith("<PERSON_") and out["email"].startswith("<EMAIL_ADDRESS_")
    assert out["note"] == "mail "
    with pytest.raises(TypeError):
        RedactedCharField(entity="PERSON", operators=PSEUDO)


# --- T3: logging ---------------------------------------------------------------------------


def test_t3_logging_filter_from_settings_scrubs_request_log_lines(
    users: tuple[Any, Any], customers: None
) -> None:
    handler = logging.getLogger("customers").handlers[0]
    assert any(isinstance(f, RedactingFilter) for f in handler.filters)
    stream = io.StringIO()
    old = handler.setStream(stream)  # type: ignore[attr-defined]
    try:
        api(users[0]).post("/api/customers/", {"name": "Ada Quill", "email": OTHER}, format="json")
    finally:
        handler.setStream(old)  # type: ignore[attr-defined]
    line = stream.getvalue()
    assert line.startswith("created customer ") and OTHER not in line
    assert "<EMAIL_ADDRESS_" in line


def test_t3_filter_withholds_while_settings_are_broken() -> None:
    f = RedactingFilter()
    record = logging.LogRecord("x", logging.INFO, __file__, 1, "mail %s", (EMAIL,), None)
    with override_settings(REDACTO={"OPERATORS": PSEUDO}):  # keyed, no key: refused
        f.filter(record)
    assert EMAIL not in record.getMessage()


# --- T4: system checks -----------------------------------------------------------------------


def _ids(conf: dict[str, Any]) -> list[str]:
    with override_settings(REDACTO=conf):
        return [m.id for m in checks.run_checks(tags=[checks.Tags.security]) if m.id]


def test_t4_checks_report_missing_key_unset_variable_and_bad_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("REDACTO_TEST_UNSET", raising=False)
    assert "redacto.E002" in _ids({"OPERATORS": PSEUDO})
    assert "redacto.E001" in _ids({**BASE, "KEY_ENV": "REDACTO_TEST_UNSET"})
    bad = {"CONFIG": {"version": 1, "rules": [{"entity": "X", "pattern": "("}]}}
    assert "redacto.E003" in _ids(bad)
    assert "redacto.E003" in _ids({"NOPE": 1})
    assert "redacto.W001" in _ids({"OPERATORS": PSEUDO, "ALLOW_PROCESS_KEY": True})
    assert not [i for i in _ids(BASE) if i.startswith("redacto.")]
    with override_settings(REDACTO={"OPERATORS": PSEUDO}):
        with pytest.raises(SystemCheckError, match="KEY_ENV"):
            call_command("check", stdout=io.StringIO(), stderr=io.StringIO())
        with pytest.raises(SettingsError):  # and it refuses to run, not just warns
            get_redactor()


def test_t4_masking_needs_no_key_and_errors_never_show_it() -> None:
    assert not [i for i in _ids({"OPERATORS": {"DEFAULT": {"type": "mask"}}}) if "redacto" in i]
    bad = {**BASE, "CONFIG": {"version": 1, "nope": 1}}
    with override_settings(REDACTO=bad), pytest.raises(SettingsError) as info:
        get_redactor()
    assert KEY not in str(info.value)


# --- T5: middleware ------------------------------------------------------------------------


def echo(request: HttpRequest) -> HttpResponse:
    return HttpResponse(
        request.body,
        content_type=request.content_type or "text/plain",
        headers={"X-Seen-Length": request.META.get("CONTENT_LENGTH", "")},
    )


def user_json(request: HttpRequest) -> JsonResponse:
    return JsonResponse({"email": EMAIL, "note": f"to {EMAIL}", "id": 7})


def image(request: HttpRequest) -> HttpResponse:
    return HttpResponse(PNG, content_type="image/png")


def stream(request: HttpRequest) -> StreamingHttpResponse:
    text = f"data: {json.dumps({'m': EMAIL})}\n\ndata: plain {OTHER}\n\n"
    return StreamingHttpResponse(
        (text[i : i + 5] for i in range(0, len(text), 5)), content_type="text/event-stream"
    )


async def aecho(request: HttpRequest) -> HttpResponse:
    return HttpResponse(request.body, content_type="text/plain")


urlpatterns = [
    path("echo", echo),
    path("user", user_json),
    path("image", image),
    path("stream", stream),
    path("health", user_json),
    path("aecho", aecho),
]

MIDDLEWARE_CONF = {
    "RULES": [
        {"path": "/echo", "fields": ["messages.*.content"], "response": False},
        {"path": "/user", "methods": ["GET"], "fields": ["email"]},
        {"path": "*"},
    ],
    "EXCLUDE": ["/health"],
    "MAX_BODY": 4096,
}


@pytest.fixture
def site() -> Iterator[Client]:
    with override_settings(ROOT_URLCONF=__name__, REDACTO=MIDDLEWARE_CONF):
        yield Client()


def test_t5_request_fields_redacted_with_true_length(site: Client) -> None:
    body = {"messages": [{"content": f"I am {EMAIL}"}], "user": EMAIL}
    r = site.post("/echo", body, content_type="application/json")
    seen = json.loads(r.content)
    assert seen == {"messages": [{"content": "I am <EMAIL_ADDRESS>"}], "user": EMAIL}
    assert r["X-Seen-Length"] == str(len(r.content))


def test_t5_refusals_and_untouched_bodies(site: Client) -> None:
    big = json.dumps({"n": "x" * 5000})
    assert site.post("/echo", big, content_type="application/json").status_code == 413
    zipped = site.post(
        "/echo", "x", content_type="text/plain", headers={"content-encoding": "gzip"}
    )
    assert zipped.status_code == 415
    assert site.post("/echo", PNG, content_type="image/png").content == PNG
    form = site.post("/echo", {"email": EMAIL})  # multipart form: untouched
    assert EMAIL.encode() in form.content
    untyped = site.generic("POST", "/echo", f"to {EMAIL}".encode(), content_type="")
    assert untyped.content == b"to <EMAIL_ADDRESS>"


def test_t5_responses_whole_streamed_and_untouched(site: Client) -> None:
    r = site.get("/user")
    assert json.loads(r.content) == {"email": "<EMAIL_ADDRESS>", "note": f"to {EMAIL}", "id": 7}
    assert (
        site.get("/health").content
        == json.dumps({"email": EMAIL, "note": f"to {EMAIL}", "id": 7}).encode()
    )  # excluded
    assert site.get("/image").content == PNG
    lines = b"".join(site.get("/stream").streaming_content).decode().split("\n")
    assert json.loads(lines[0][len("data: ") :]) == {"m": "<EMAIL_ADDRESS>"}
    assert lines[2] == "data: plain <EMAIL_ADDRESS>"


def test_t5_async_stack_redacts_too() -> None:
    with override_settings(ROOT_URLCONF=__name__, REDACTO=MIDDLEWARE_CONF):
        r = asyncio.run(AsyncClient().post("/aecho", f"to {EMAIL}", content_type="text/plain"))
    assert r.content == b"to <EMAIL_ADDRESS>"


def test_t5_compressed_response_left_alone_once() -> None:
    def zipped(request: HttpRequest) -> HttpResponse:
        return HttpResponse(
            b"packed", content_type="text/plain", headers={"Content-Encoding": "gzip"}
        )

    from redacto.integrations.django import RedactoMiddleware

    middleware = RedactoMiddleware(zipped)
    request = HttpRequest()
    request.method = "GET"
    request.path_info = "/z"
    with override_settings(REDACTO={}):
        with pytest.warns(RuntimeWarning, match="GZipMiddleware"):
            assert middleware(request).content == b"packed"
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            middleware(request)


def test_t5_example_feedback_is_pseudonymized_before_the_view() -> None:
    r = Client().post(
        "/api/feedback/", {"text": f"call me at {EMAIL}"}, content_type="application/json"
    )
    assert r.status_code == 201
    stored = Feedback.objects.get().text
    assert EMAIL not in stored and stored.startswith("call me at <EMAIL_ADDRESS_")


# --- review fixes ----------------------------------------------------------------------------


def test_renderer_and_mixin_redact_values_drf_would_stringify(
    users: tuple[Any, Any], customers: None
) -> None:
    emails = Customer.objects.values_list("email", flat=True)
    rendered = RedactingJSONRenderer().render(
        {"list": emails, "set": {OTHER}, "gen": (e for e in [EMAIL]), "raw": EMAIL.encode()},
        renderer_context={},
    )
    assert EMAIL.encode() not in rendered and OTHER.encode() not in rendered

    class Tags(RedactingSerializerMixin, serializers.Serializer):  # type: ignore[misc]
        tags = serializers.SerializerMethodField()

        class Meta:
            redact_fields = ["tags"]

        def get_tags(self, obj: Any) -> set[str]:
            return {EMAIL}

    assert EMAIL not in json.dumps(Tags({}).data)


def test_keyed_operators_on_fields_need_a_key_too() -> None:
    class Keyed(RedactingSerializerMixin, serializers.Serializer):  # type: ignore[misc]
        email = serializers.CharField()

        class Meta:
            redact_fields = {"email": PSEUDO}

    class Field(serializers.Serializer):  # type: ignore[misc]
        email = RedactedCharField(operators=PSEUDO)

    with override_settings(REDACTO={}):
        with pytest.raises(SettingsError, match="no key"):
            _ = Keyed({"email": EMAIL}).data
        with pytest.raises(SettingsError, match="no key"):
            _ = Field({"email": EMAIL}).data
    with override_settings(REDACTO={"KEY_ENV": "REDACTO_KEY"}):
        assert Keyed({"email": EMAIL}).data["email"].startswith("<EMAIL_ADDRESS_")
    with override_settings(REDACTO={"ALLOW_PROCESS_KEY": True}):
        assert Field({"email": EMAIL}).data["email"].startswith("<EMAIL_ADDRESS_")


def test_filter_setup_never_deadlocks_on_captured_warnings() -> None:
    import threading

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(RedactingFilter())
    root = logging.getLogger()
    root.addHandler(handler)
    logging.captureWarnings(True)
    done = threading.Event()

    def log_once() -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("always")
            logging.getLogger("redacto-deadlock").warning("mail %s", EMAIL)
        done.set()

    try:
        with override_settings(REDACTO={"OPERATORS": PSEUDO, "ALLOW_PROCESS_KEY": True}):
            worker = threading.Thread(target=log_once, daemon=True)
            worker.start()
            assert done.wait(10), "logging deadlocked while the filter set itself up"
    finally:
        logging.captureWarnings(False)
        root.removeHandler(handler)
    assert EMAIL not in stream.getvalue() and "<EMAIL_ADDRESS_" in stream.getvalue()


def test_checks_catch_bad_operators_and_permissions_and_hide_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert "redacto.E003" in _ids({"OPERATORS": {"DEFAULT": "mask"}})
    assert "redacto.E003" in _ids({"OPERATORS": {"DEFAULT": {"type": "no-such-operator"}}})
    assert "redacto.E003" in _ids({**BASE, "UNMASK_PERMISSION": "no.such.Permission"})
    secret = "s3cr3t value-that-is-a-key!"  # pasted into KEY_ENV by mistake
    monkeypatch.delenv(secret, raising=False)
    with override_settings(REDACTO={"KEY_ENV": secret}):
        messages = checks.run_checks(tags=[checks.Tags.security])
    assert any(m.id == "redacto.E001" for m in messages)
    assert all(secret not in str(m) for m in messages)


def test_django_upload_limit_still_applies(site: Client) -> None:
    with override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=100):
        r = site.post("/echo", "x" * 200, content_type="text/plain")
    assert r.status_code == 413


def test_request_json_read_as_django_reads_it(site: Client) -> None:
    body = {"messages": [{"content": f"I am {EMAIL}"}]}
    for encoding in ("utf-16-le", "utf-16", "utf-32"):
        raw = json.dumps(body).encode(encoding)
        r = site.generic("POST", "/echo", raw, content_type="application/json")
        assert json.loads(r.content) == {"messages": [{"content": "I am <EMAIL_ADDRESS>"}]}
    bad = site.post("/echo", f'{{"broken": "{EMAIL}"', content_type="application/json")
    assert bad.status_code == 400 and EMAIL.encode() not in bad.content
    ebcdic = json.dumps(body).encode("cp037")
    r = site.generic("POST", "/echo", ebcdic, content_type="application/json; charset=cp037")
    assert r.status_code in (400, 415) and EMAIL.encode() not in r.content
    r = site.generic(
        "POST", "/echo", f"to {EMAIL}".encode("utf-16"), content_type="text/plain; charset=utf-16"
    )
    assert r.status_code == 415
