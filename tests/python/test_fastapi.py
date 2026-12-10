"""F06: FastAPI / Starlette middleware, session store and response decorator (T1-T4)."""

import asyncio
import gzip
import importlib.util
import json
import tracemalloc
import warnings
from collections.abc import AsyncIterator, Iterator, MutableMapping
from pathlib import Path
from typing import Annotated, Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

import redacto  # noqa: E402
from fastapi import Depends, FastAPI, Request  # noqa: E402
from fastapi.responses import PlainTextResponse, Response, StreamingResponse  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pydantic import BaseModel  # noqa: E402
from redacto import Session  # noqa: E402
from redacto._web import LineStreamer, parse_fields, redact_json  # noqa: E402
from redacto.integrations.fastapi import (  # noqa: E402
    RedactoMiddleware,
    Rule,
    SessionStore,
    redact_response,
    redacto_session,
)

EMAIL = "jane@example.com"
OTHER = "omar@example.org"
KEY = "test-key-not-secret"
PSEUDO = {"DEFAULT": {"type": "pseudonym"}}
PNG = b"\x89PNG\r\n\x1a\n" + EMAIL.encode() + b"\x00\xff"


@pytest.fixture
def keyed(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("REDACTO_TEST_KEY", KEY)
    return "REDACTO_TEST_KEY"


def echo_app(**middleware: Any) -> FastAPI:
    app = FastAPI()
    app.add_middleware(RedactoMiddleware, **middleware)

    @app.post("/echo")
    async def echo(request: Request) -> Response:
        raw = await request.body()
        length = request.headers.get("content-length")
        return Response(
            raw,
            media_type=request.headers.get("content-type", "text/plain"),
            headers={"x-seen-length": str(length), "x-raw-length": str(len(raw))},
        )

    @app.get("/user")
    async def user() -> dict[str, Any]:
        return {"email": EMAIL, "note": f"write to {EMAIL}", "id": 7}

    @app.post("/user")
    async def post_user() -> dict[str, Any]:
        return {"email": EMAIL}

    @app.get("/health")
    async def health() -> PlainTextResponse:
        return PlainTextResponse(f"ok {EMAIL}")

    @app.get("/image")
    async def image() -> Response:
        return Response(PNG, media_type="image/png")

    @app.get("/session")
    async def session(s: Annotated[Session, Depends(redacto_session)]) -> dict[str, int]:
        return {"id": id(s)}

    return app


# --- T1: requests ----------------------------------------------------------------------------


def test_t1_request_field_pseudonymized_before_route_with_true_length(keyed: str) -> None:
    rules = [Rule("/echo", fields=["messages.*.content"], response=False)]
    client = TestClient(echo_app(rules=rules, operators=PSEUDO, key_env=keyed))
    body = {"messages": [{"role": "user", "content": f"I am {EMAIL}"}], "user": EMAIL}
    r = client.post("/echo", json=body)
    seen = r.json()
    assert EMAIL not in seen["messages"][0]["content"]
    assert seen["messages"][0]["content"].startswith("I am <EMAIL_ADDRESS_")
    assert seen["user"] == EMAIL  # not a selected field
    assert r.headers["x-seen-length"] == r.headers["x-raw-length"] == str(len(r.content))
    # Same key, new process-independent pseudonym: stable across requests without a header.
    again = client.post("/echo", json=body).json()
    assert again["messages"][0]["content"] == seen["messages"][0]["content"]


def test_t1_text_is_redacted_and_invalid_json_is_refused() -> None:
    client = TestClient(echo_app(rules=[Rule("/echo", response=False)]))
    r = client.post("/echo", content=f"mail {EMAIL}", headers={"content-type": "text/plain"})
    assert r.text == "mail <EMAIL_ADDRESS>"
    bad = f'{{"broken": "{EMAIL}"'
    r = client.post("/echo", content=bad, headers={"content-type": "application/json"})
    assert r.status_code == 400 and EMAIL not in r.text


def test_t1_over_cap_is_refused_never_passed_raw() -> None:
    seen: list[bytes] = []
    app = FastAPI()
    app.add_middleware(RedactoMiddleware, max_body=64)

    @app.post("/in")
    async def take(request: Request) -> dict[str, bool]:
        seen.append(await request.body())
        return {"ok": True}

    client = TestClient(app)
    big = json.dumps({"note": EMAIL * 10})
    r = client.post("/in", content=big, headers={"content-type": "application/json"})
    assert r.status_code == 413 and seen == []

    def chunks() -> Iterator[bytes]:  # no Content-Length: counted as it arrives
        for _ in range(10):
            yield EMAIL.encode()

    r = client.post("/in", content=chunks(), headers={"content-type": "text/plain"})
    assert r.status_code == 413 and seen == []
    r = client.post(
        "/in", content=b"x", headers={"content-type": "text/plain", "content-encoding": "gzip"}
    )
    assert r.status_code == 415 and seen == []


def test_t1_other_request_types_pass_untouched() -> None:
    client = TestClient(echo_app(rules=[Rule("/echo", response=False)]))
    r = client.post("/echo", content=PNG, headers={"content-type": "image/png"})
    assert r.content == PNG


# --- T2: responses ---------------------------------------------------------------------------


def test_t2_response_field_masked_and_length_fixed() -> None:
    mask = {"EMAIL_ADDRESS": {"type": "mask", "masking_char": "*", "chars_to_mask": 4}}
    rules = [Rule("/user", methods=["GET"], request=False, fields=["email"], operators=mask)]
    client = TestClient(echo_app(rules=rules))
    r = client.get("/user")
    assert r.json() == {"email": "****@example.com", "note": f"write to {EMAIL}", "id": 7}
    assert r.headers["content-length"] == str(len(r.content))


def test_t2_untouched_routes_are_byte_identical() -> None:
    rules = [Rule("/user", methods=["GET"]), Rule("/image")]
    client = TestClient(echo_app(rules=rules, exclude=["/health"]))
    assert client.get("/image").content == PNG  # matched rule, but not a text type
    assert client.get("/health").content == f"ok {EMAIL}".encode()  # excluded
    assert client.post("/user").content == b'{"email":"%s"}' % EMAIL.encode()  # method unmatched
    assert client.get("/user").json()["email"] == "<EMAIL_ADDRESS>"


def test_t2_compressed_responses_left_alone_with_one_warning() -> None:
    app = FastAPI()
    app.add_middleware(RedactoMiddleware)
    packed = gzip.compress(f"mail {EMAIL}".encode())

    @app.get("/z")
    async def z() -> Response:
        return Response(packed, media_type="text/plain", headers={"content-encoding": "gzip"})

    client = TestClient(app)
    with pytest.warns(RuntimeWarning, match="compress"):
        assert client.get("/z").text == f"mail {EMAIL}"  # left alone (client unzips)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        client.get("/z")  # once only


def test_t2_decorator_sync_async_models_and_dependencies(keyed: str) -> None:
    class Profile(BaseModel):
        email: str
        name: str

    app = FastAPI()

    def who(request: Request) -> str:
        return request.query_params.get("who", EMAIL)

    @app.get("/a")
    @redact_response
    async def a(person: Annotated[str, Depends(who)]) -> dict[str, str]:
        return {"email": person}

    @app.get("/s")
    @redact_response(fields=["email"], operators=PSEUDO, key_env=keyed)
    def s() -> Profile:
        return Profile(email=EMAIL, name=f"cc {OTHER}")

    @app.get("/t")
    @redact_response
    def t() -> str:
        return f"to {EMAIL}"

    @app.get("/r")
    @redact_response
    async def r() -> Response:
        return PlainTextResponse(EMAIL)

    client = TestClient(app)
    assert client.get("/a", params={"who": OTHER}).json() == {"email": "<EMAIL_ADDRESS>"}
    profile = client.get("/s").json()
    assert profile["email"].startswith("<EMAIL_ADDRESS_") and profile["name"] == f"cc {OTHER}"
    assert client.get("/t").json() == "to <EMAIL_ADDRESS>"
    assert client.get("/r").text == EMAIL


# --- T3: sessions ----------------------------------------------------------------------------


def test_t3_conversation_id_shares_one_session(keyed: str) -> None:
    client = TestClient(echo_app(operators=PSEUDO, key_env=keyed))
    a1 = client.get("/session", headers={"x-conversation-id": "conv-a"}).json()["id"]
    a2 = client.get("/session", headers={"x-conversation-id": "conv-a"}).json()["id"]
    b = client.get("/session", headers={"x-conversation-id": "conv-b"}).json()["id"]
    assert a1 == a2 != b
    send = {"content-type": "text/plain"}
    one = client.post(
        "/echo", content=f"{EMAIL} {OTHER}", headers={**send, "x-conversation-id": "c"}
    )
    two = client.post("/echo", content=f"{OTHER}", headers={**send, "x-conversation-id": "c"})
    assert one.text.split()[1] == two.text  # same surrogate on a later turn


def test_t3_session_store_is_bounded_lru_with_ttl(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1000.0]
    monkeypatch.setattr("redacto.integrations.fastapi.time.monotonic", lambda: now[0])
    store = SessionStore(max_sessions=2, ttl=10)
    a = store.get("a", Session)
    store.get("b", Session)
    assert store.get("a", Session) is a  # refreshed: "b" is now the oldest
    store.get("c", Session)
    assert len(store) == 2 and store.get("a", Session) is a
    now[0] += 11
    assert store.get("a", Session) is not a  # expired
    assert len(store) == 1
    assert "a" not in repr(store) and "2" in repr(store)
    with pytest.raises(ValueError):
        SessionStore(max_sessions=0)


def test_t3_dependency_without_middleware_says_so() -> None:
    app = FastAPI()

    @app.get("/s")
    async def s(session: Annotated[Session, Depends(redacto_session)]) -> str:
        return repr(session)

    with pytest.raises(RuntimeError, match="RedactoMiddleware"):
        TestClient(app).get("/s")


def test_t3_keyless_keyed_setup_warns_once_at_setup() -> None:
    with pytest.warns(redacto.NoKeyWarning):
        middleware = RedactoMiddleware(echo_app(), operators=PSEUDO)
    client = TestClient(middleware)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        for _ in range(3):
            client.post("/echo", content=EMAIL, headers={"content-type": "text/plain"})


def test_bad_setup_raises_clearly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("REDACTO_TEST_MISSING", raising=False)
    with pytest.raises(ValueError, match="REDACTO_TEST_MISSING"):
        RedactoMiddleware(echo_app(), key_env="REDACTO_TEST_MISSING")
    with pytest.raises(TypeError):
        Rule(methods="POST")
    with pytest.raises(ValueError):
        Rule(fields=["a..b"])
    with pytest.raises(TypeError):
        RedactoMiddleware(echo_app(), exclude="/health")


# --- T4: streaming ---------------------------------------------------------------------------


def test_t4_sse_split_values_found_and_json_data_field_aware() -> None:
    app = FastAPI()
    app.add_middleware(RedactoMiddleware, rules=[Rule(fields=["delta"])])
    event = json.dumps({"delta": f"hi {EMAIL}", "user": EMAIL})

    @app.get("/sse")
    async def sse() -> StreamingResponse:
        async def gen() -> AsyncIterator[str]:
            text = f"data: {event}\n\ndata: plain {OTHER}\n\nevent: done\n\n"
            for i in range(0, len(text), 5):  # values split across chunks
                yield text[i : i + 5]

        return StreamingResponse(gen(), media_type="text/event-stream")

    r = TestClient(app).get("/sse")
    assert "content-length" not in r.headers or r.headers["content-length"] == str(len(r.content))
    lines = r.text.split("\n")
    assert json.loads(lines[0][len("data: ") :]) == {"delta": "hi <EMAIL_ADDRESS>", "user": EMAIL}
    assert lines[2] == "data: plain <EMAIL_ADDRESS>"
    assert lines[4] == "event: done"


def test_t4_ndjson_and_big_text_stream() -> None:
    app = FastAPI()
    app.add_middleware(RedactoMiddleware, max_body=1024)

    @app.get("/nd")
    async def nd() -> StreamingResponse:
        async def gen() -> AsyncIterator[bytes]:
            for _ in range(3):
                yield (json.dumps({"m": EMAIL}) + "\n").encode()

        return StreamingResponse(gen(), media_type="application/x-ndjson")

    @app.get("/big")
    async def big() -> PlainTextResponse:
        return PlainTextResponse((f"to {EMAIL}\n") * 500)  # past max_body: streamed

    client = TestClient(app)
    assert client.get("/nd").text == '{"m":"<EMAIL_ADDRESS>"}\n' * 3
    r = client.get("/big")
    assert r.text == "to <EMAIL_ADDRESS>\n" * 500
    assert "content-length" not in r.headers


def test_t4_twenty_megabytes_of_sse_stay_under_five_megabytes() -> None:
    line = f"data: token for {EMAIL} and more filler text\n\n".encode()
    chunk = line * (65536 // len(line))
    total = 20 * 1024 * 1024
    out = {"bytes": 0, "emails": 0}

    async def app(scope: Any, receive: Any, send: Any) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/event-stream")],
            }
        )
        sent = 0
        while sent < total:
            await send({"type": "http.response.body", "body": chunk, "more_body": True})
            sent += len(chunk)
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: MutableMapping[str, Any]) -> None:
        body = message.get("body", b"")
        out["bytes"] += len(body)
        out["emails"] += body.count(EMAIL.encode())

    middleware = RedactoMiddleware(app)
    scope = {"type": "http", "method": "GET", "path": "/s", "headers": []}
    tracemalloc.start()
    try:
        asyncio.run(middleware(scope, receive, send))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert out["bytes"] > total * 0.9 and out["emails"] == 0
    assert peak < 5 * 1024 * 1024, f"peak {peak / 1e6:.1f} MB"


def test_line_streamer_holds_at_most_one_line_and_cuts_long_ones() -> None:
    pieces: list[bytes] = []

    def scrub(b: bytes) -> bytes:
        pieces.append(b)
        return b.upper()

    s = LineStreamer(scrub, max_line=8)
    assert s.feed(b"ab") == b""
    assert s.feed(b"c\nde") == b"ABC\n"
    assert s.feed(b"fgh ijklm") == b"DEFGH "  # over the cap: cut at the space
    assert s.feed("é".encode() * 6) == b"IJKLM" + "é".encode() * 5  # never splits a char
    assert s.close() == "é".encode()
    for piece in pieces:
        piece.decode("utf-8")
    assert s.peak == 17  # bounded by the cap plus one chunk


def test_json_paths_walk_lists_and_keys_stay() -> None:
    value = {"messages": [{"content": EMAIL, "role": EMAIL}], EMAIL: EMAIL, "n": [1, None]}
    out = redact_json(value, str.upper, parse_fields(["messages.*.content", "n.0"]))
    assert out == {
        "messages": [{"content": EMAIL.upper(), "role": EMAIL}],
        EMAIL: EMAIL,
        "n": [1, None],
    }
    assert redact_json(value, str.upper, None)[EMAIL] == EMAIL.upper()


def test_redacts_with_starlette_alone() -> None:
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    async def home(request: Request) -> JSONResponse:
        return JSONResponse({"m": EMAIL})

    app = Starlette(routes=[Route("/", home)])
    app.add_middleware(RedactoMiddleware)
    assert TestClient(app).get("/").json() == {"m": "<EMAIL_ADDRESS>"}


def test_t5_llm_proxy_example_keeps_values_from_the_model_and_restores_the_answer(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("REDACTO_KEY", KEY)
    spec = importlib.util.spec_from_file_location(
        "llm_proxy_example", root / "examples" / "fastapi_llm_proxy" / "app.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    prompts: list[str] = []
    real = module.fake_llm

    def spy(messages: list[dict[str, Any]]) -> str:
        prompts.extend(m["content"] for m in messages)
        return real(messages)  # type: ignore[no-any-return]

    monkeypatch.setattr(module, "fake_llm", spy)
    client = TestClient(module.app)
    head = {"x-conversation-id": "example-conversation"}
    turn = {"messages": [{"role": "user", "content": f"Email {EMAIL} please"}]}
    first = client.post("/v1/chat/completions", json=turn, headers=head).json()
    second = client.post("/v1/chat/completions", json=turn, headers=head).json()
    assert prompts and all(EMAIL not in p for p in prompts)
    assert prompts[0] == prompts[1] and "<EMAIL_ADDRESS_" in prompts[0]
    assert first["choices"] == second["choices"]
    assert first["choices"][0]["message"]["content"] == f"You said: Email {EMAIL} please"
    assert second["redacto"]["surrogates_in_conversation"] == 1


def test_readme_fastapi_example_runs(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDACTO_KEY", KEY)
    readme = (root / "README.md").read_text(encoding="utf-8")
    section = readme.split("## FastAPI and Starlette", 1)[1]
    code = section.split("```python\n", 1)[1].split("```", 1)[0]
    scope: dict[str, Any] = {}
    exec(compile(code, "<readme-fastapi>", "exec"), scope)  # noqa: S102 - fixed text
    body = {"messages": [{"role": "user", "content": f"I am {EMAIL}"}]}
    seen = TestClient(scope["app"]).post("/v1/chat/completions", json=body).json()
    assert seen["prompt_the_model_sees"].startswith("I am <EMAIL_ADDRESS_")


# --- review fixes ----------------------------------------------------------------------------


def test_untyped_request_bodies_are_redacted_like_fastapi_parses_them() -> None:
    app = FastAPI()
    app.add_middleware(RedactoMiddleware, rules=[Rule(response=False)])
    seen: list[Any] = []

    @app.post("/chat")
    async def chat(body: dict[str, Any]) -> dict[str, bool]:
        seen.append(body)
        return {"ok": True}

    @app.post("/raw")
    async def raw(request: Request) -> Response:
        return Response(await request.body(), media_type="application/octet-stream")

    client = TestClient(app)
    payload = json.dumps({"messages": [{"content": f"I am {EMAIL}"}]}).encode()
    status = client.post("/chat", content=payload).status_code  # no Content-Type sent
    # FastAPI 0.110 parses it as JSON (so it must arrive redacted); newer versions refuse it.
    assert (status, seen) in (
        (200, [{"messages": [{"content": "I am <EMAIL_ADDRESS>"}]}]),
        (422, []),
    )
    assert client.post("/raw", content=f"to {EMAIL}".encode()).content == b"to <EMAIL_ADDRESS>"
    assert client.post("/raw", content=PNG).content == PNG  # untyped binary left alone


def test_deep_json_never_fails_open() -> None:
    deep: Any = EMAIL
    for _ in range(200):
        deep = [deep]
    out = redact_json({"a": deep}, str.upper, None)["a"]
    for _ in range(200):
        out = out[0]
    assert out == EMAIL.upper()
    client = TestClient(echo_app(rules=[Rule("/echo", response=False)]))
    too_deep = "[" * 100_000 + json.dumps(EMAIL) + "]" * 100_000  # json.loads recursion limit
    r = client.post("/echo", content=too_deep, headers={"content-type": "application/json"})
    # Python 3.14+ limits JSON depth by stack size, not a fixed count, so this body may parse.
    # Either way it never reaches the app unredacted: refused, or parsed and redacted.
    assert EMAIL not in r.text
    if r.status_code == 200:
        assert "<EMAIL_ADDRESS>" in r.text
    else:
        assert r.status_code == 400


@pytest.mark.parametrize("step", ["read", "write"])
def test_json_too_deep_to_read_or_write_is_refused(
    step: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import redacto._web as web

    def too_deep(*args: Any, **kwargs: Any) -> Any:
        raise RecursionError

    body = json.dumps({"note": f"mail {EMAIL}"}).encode()
    client = TestClient(echo_app(rules=[Rule("/echo", response=False)]))
    if step == "read":
        monkeypatch.setattr(json, "loads", too_deep)  # the module redacto._web reads with
    else:  # only the redacted body's writer: the refusal reply is written by fastapi's own import
        monkeypatch.setattr(web, "_dump", too_deep)
    r = client.post("/echo", content=body, headers={"content-type": "application/json"})
    assert r.status_code == 400 and EMAIL not in r.text


def test_decorator_redacts_nested_models_tuples_and_dataclasses() -> None:
    from dataclasses import dataclass

    class Profile(BaseModel):
        email: str

    @dataclass
    class Card:
        owner: str

    app = FastAPI()

    @app.get("/n")
    @redact_response
    def nested() -> Any:
        return {"users": [Profile(email=EMAIL)], "pair": (EMAIL, 1), "card": Card(owner=OTHER)}

    body = TestClient(app).get("/n").json()
    assert body == {
        "users": [{"email": "<EMAIL_ADDRESS>"}],
        "pair": ["<EMAIL_ADDRESS>", 1],
        "card": {"owner": "<EMAIL_ADDRESS>"},
    }


def test_range_requests_get_the_whole_redacted_body(tmp_path: Path) -> None:
    from fastapi.responses import FileResponse

    page = tmp_path / "notes.txt"
    page.write_text(f"write to {EMAIL} today\n", encoding="utf-8", newline="\n")
    app = FastAPI()
    app.add_middleware(RedactoMiddleware)

    @app.get("/notes")
    async def notes() -> FileResponse:
        return FileResponse(page, media_type="text/plain")

    client = TestClient(app)
    for ranges in ("bytes=0-9,10-", "bytes=9-14"):
        r = client.get("/notes", headers={"range": ranges})
        assert r.status_code == 200, ranges
        assert r.text == "write to <EMAIL_ADDRESS> today\n"


def test_odd_charsets_and_line_separators_do_not_break_redaction() -> None:
    client = TestClient(echo_app(rules=[Rule("/echo", response=False)]))
    for charset in ("base64", "rot13", "no-such-charset", "utf-16", "cp037"):
        head = {"content-type": f"text/plain; charset={charset}"}
        r = client.post("/echo", content=f"to {EMAIL}".encode(), headers=head)
        assert r.status_code == 415 and EMAIL.encode() not in r.content, charset
    head = {"content-type": "text/plain; charset=latin-1"}
    r = client.post("/echo", content=f"to {EMAIL}".encode("latin-1"), headers=head)
    assert r.status_code == 200 and r.content == b"to <EMAIL_ADDRESS>"

    app = FastAPI()
    app.add_middleware(RedactoMiddleware, rules=[Rule(fields=["m"])])
    line = json.dumps({"m": f"a\u2028b {EMAIL}", "keep": EMAIL}, ensure_ascii=False) + "\n"

    @app.get("/nd")
    async def nd() -> StreamingResponse:
        async def gen() -> AsyncIterator[bytes]:
            yield line.encode()

        return StreamingResponse(gen(), media_type="application/x-ndjson")

    got = json.loads(TestClient(app).get("/nd").text)
    assert got == {"m": "a\u2028b <EMAIL_ADDRESS>", "keep": EMAIL}  # field-aware, not text


# F14 security review: request bodies are read as the application reads them -----------------
SSN = "987-65-4321"


def _seen(r: Any, encoding: str = "utf-8") -> Any:
    return json.loads(r.content.decode(encoding))


@pytest.mark.parametrize(
    ("raw", "encoding"),
    [
        (json.dumps({"ssn": SSN, "mail": EMAIL}).encode("utf-16-le"), "utf-16-le"),
        (json.dumps({"ssn": SSN, "mail": EMAIL}).encode("utf-16"), "utf-16"),
        (json.dumps({"ssn": SSN, "mail": EMAIL}).encode("utf-32-be"), "utf-32-be"),
        (b"\xef\xbb\xbf" + json.dumps({"ssn": SSN, "mail": EMAIL}).encode(), "utf-8-sig"),
    ],
)
def test_json_bodies_in_any_json_encoding_are_redacted(raw: bytes, encoding: str) -> None:
    app = FastAPI()
    app.add_middleware(RedactoMiddleware, rules=[Rule("/in", response=False)])
    seen: list[Any] = []

    @app.post("/in")
    async def take(request: Request) -> dict[str, bool]:
        seen.append(await request.json())  # Starlette parses the bytes, whatever the charset
        return {"ok": True}

    client = TestClient(app)
    for head in ({"content-type": "application/json"}, {}):  # declared, and untyped
        seen.clear()
        r = client.post("/in", content=raw, headers=head)
        assert r.status_code == 200, (encoding, head)
        assert seen == [{"ssn": "<US_SSN>", "mail": "<EMAIL_ADDRESS>"}], (encoding, head)


def test_json_escapes_are_decoded_before_detection() -> None:
    client = TestClient(echo_app(rules=[Rule("/echo", response=False)]))
    raw = b'{"mail": "jane\\u0040example.com"}'
    r = client.post("/echo", content=raw, headers={"content-type": "application/json"})
    assert _seen(r) == {"mail": "<EMAIL_ADDRESS>"}


def test_json_body_that_does_not_match_its_declared_charset_is_refused() -> None:
    client = TestClient(echo_app(rules=[Rule("/echo", response=False)]))
    raw = json.dumps({"mail": EMAIL}).encode("cp037")
    for charset in ("cp037", "utf-16", "no-such-charset"):
        body = raw if charset == "cp037" else json.dumps({"mail": EMAIL}).encode()
        head = {"content-type": f"application/json; charset={charset}"}
        r = client.post("/echo", content=body, headers=head)
        assert r.status_code in (400, 415) and EMAIL.encode() not in r.content, charset
    head = {"content-type": "application/json; charset=utf-16"}
    r = client.post("/echo", content=json.dumps({"mail": EMAIL}).encode("utf-16"), headers=head)
    assert r.status_code == 200 and _seen(r, "utf-16") == {"mail": "<EMAIL_ADDRESS>"}


def test_session_store_bounds_each_vault_and_all_vaults_together(keyed: str) -> None:
    store = SessionStore(max_vault=3, max_total=5)
    client = TestClient(
        echo_app(key_env=keyed, operators=PSEUDO, sessions=store, rules=[Rule(response=False)])
    )

    def send(conversation: str, n: int) -> None:
        mails = [f"user{i}@example.com" for i in range(n)]
        client.post(
            "/echo", json={"m": " ".join(mails)}, headers={"x-conversation-id": conversation}
        )

    send("a", 2)
    first = store.get("a", lambda: Session(KEY))
    assert len(first) == 2
    send("a", 4)  # past max_vault: wiped after the request, the next one starts afresh
    assert len(first) == 0 and len(store.get("a", lambda: Session(KEY))) == 0
    send("b", 3)
    send("c", 3)  # 6 > max_total: the least recently used vault is wiped
    assert store._total <= store.max_total
    with pytest.raises(ValueError):
        SessionStore(max_vault=10, max_total=5)
