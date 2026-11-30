"""The reference receiver, tested in-process through its ASGI interface.

These are unit tests of our own implementation. The black-box conformance
suite that can test any receiver over HTTPS is a separate package.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from starlette.testclient import TestClient

import ahp_kit.receiver.app as app_module
from ahp_kit.receiver import create_app
from support import (
    ALPHA,
    RECEIVER,
    TOKENS,
    XRAY,
    body,
    headers,
    inline_blob,
    inline_text,
    make_config,
    new_id,
    sha256,
    text_message,
)

HANDOFF = "/api/ahp/v1/handoffs"
DISCOVERY = "/.well-known/agent-handoff-spec.json"


def post(client, document, *, raw: bytes | None = None, **header_args):
    hdrs = headers(**header_args)
    content = raw if raw is not None else json.dumps(document).encode()
    return client.post(HANDOFF, content=content, headers=hdrs)


def assert_problem(response, status: int, slug: str | None = None):
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    problem = response.json()
    assert problem["status"] == status
    if slug is not None:
        assert problem["type"].endswith("/" + slug), problem["type"]
    return problem


# --- discovery (7) ---------------------------------------------------------------------


def test_discovery_requires_authentication(client):
    response = client.get(DISCOVERY)
    assert_problem(response, 401, "unauthenticated")
    assert response.headers["www-authenticate"].startswith("Bearer")
    response = client.get(DISCOVERY, headers={"Authorization": "Bearer wrong"})
    assert 'error="invalid_token"' in response.headers["www-authenticate"]


def test_discovery_document(client):
    response = client.get(DISCOVERY, headers={"Authorization": f"Bearer {TOKENS['alpha-a']}"})
    assert response.status_code == 200
    assert response.headers["content-type"].split(";")[0] == "application/json"
    assert "no-store" in response.headers["cache-control"]
    assert response.json() == {"v1": {"handoff_endpoint_url": RECEIVER + HANDOFF}}


def test_public_discovery(tmp_path):
    with TestClient(create_app(make_config(tmp_path, public_discovery=True)), base_url=RECEIVER) as c:
        assert c.get(DISCOVERY).status_code == 200


# --- successful transfers (9, 10) --------------------------------------------------------


def test_minimal_handoff(client, state):
    thread = new_id()
    response = post(client, body(), thread=thread)
    assert response.status_code == 200
    assert response.headers["content-type"].split(";")[0] == "application/json"
    assert response.headers["cache-control"] == "no-store"
    redirect = response.json()["redirect_url"]
    assert redirect.startswith(RECEIVER + "/continue/")
    view = state(thread=thread)["thread"]
    assert len(view["handoffs"]) == 1


def test_conversation_both_forms_in_order(client, state):
    thread = new_id()
    conversation = [
        text_message("user", "Which agreement is broadest?", single=True),
        text_message("assistant", "The first one, subject to a check."),
        text_message("user", "Please check it."),
    ]
    assert post(client, body(conversation=conversation), thread=thread).status_code == 200
    messages = state(thread=thread)["thread"]["handoffs"][0]["messages"]
    assert [m["role"] for m in messages] == ["user", "assistant", "user"]
    assert messages[0]["text_sha256"] == sha256("Which agreement is broadest?")


def test_inline_resources_and_dual_representation(client, state):
    thread = new_id()
    pdf_bytes = b"%PDF-1.4 fake test bytes"
    dual = inline_blob("agreement.pdf", pdf_bytes, "application/pdf")
    dual["text"] = {"type": "inline_text", "mime_type": "text/plain; charset=utf-8", "data": "Extracted text."}
    resources = [inline_text("notes.txt", "Focus on section 8."), dual]
    assert post(client, body(resources=resources), thread=thread).status_code == 200
    stored = state(thread=thread)["thread"]["handoffs"][0]["resources"]
    assert len(stored) == 2
    assert stored[0]["text_sha256"] == sha256("Focus on section 8.")
    assert stored[1]["blob_sha256"] == sha256(pdf_bytes)
    assert stored[1]["text_sha256"] == sha256("Extracted text.")


# --- idempotency (11) -------------------------------------------------------------------


def test_same_key_same_request_replays(client, state):
    thread, key = new_id(), new_id()
    first = post(client, body(), thread=thread, key=key)
    totals_before = state()["totals"]
    second = post(client, body(), thread=thread, key=key)
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()
    assert state()["totals"] == totals_before


def test_same_key_semantically_equal_body_replays(client):
    thread, key = new_id(), new_id()
    document = body(conversation=[text_message("user", "x")])
    variant = body(conversation=[text_message("user", "x", single=True)])
    variant["x-unknown"] = True
    first = post(client, document, thread=thread, key=key)
    second = post(client, variant, thread=thread, key=key)
    assert second.status_code == 200 and second.json() == first.json()


def test_uppercase_key_is_the_same_key(client):
    thread, key = new_id(), new_id()
    first = post(client, body(), thread=thread, key=key)
    second = post(client, body(), thread=thread, key=key.upper())
    assert second.status_code == 200 and second.json() == first.json()


def test_same_key_different_request_conflicts(client, state):
    thread, key = new_id(), new_id()
    assert post(client, body(), thread=thread, key=key).status_code == 200
    before = state(thread=thread)
    assert_problem(post(client, body(objective="Something else entirely."), thread=thread, key=key), 409, "idempotency-key-reused")
    assert state(thread=thread) == before


@pytest.mark.anyio
async def test_concurrent_duplicates_have_one_effect(config):
    app = create_app(config)
    thread, key = new_id(), new_id()
    hdrs = headers(thread=thread, key=key)
    payload = json.dumps(body(resources=[inline_text("a.txt", "A")])).encode()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=RECEIVER) as client:
        responses = await asyncio.gather(*[client.post(HANDOFF, content=payload, headers=hdrs) for _ in range(12)])
        assert {r.status_code for r in responses} == {200}
        assert len({r.json()["redirect_url"] for r in responses}) == 1
        view = (await client.get("/_ahp-test/state", params={"thread_id": thread},
                                 headers={"Authorization": f"Bearer {TOKENS['alpha-a']}"})).json()
    assert len(view["thread"]["handoffs"]) == 1
    assert view["totals"]["resources"] == 1


def test_failed_handoff_leaves_no_success(client, state, monkeypatch):
    thread, key = new_id(), new_id()
    real = app_module._store_handoff
    calls = {"n": 0}

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("simulated crash before commit")
        return real(*args, **kwargs)

    monkeypatch.setattr(app_module, "_store_handoff", flaky)
    assert_problem(post(client, body(), thread=thread, key=key), 500, "internal-error")
    assert state(thread=thread)["thread"] is None
    assert state()["totals"]["idempotency_records"] == 0
    retry = post(client, body(), thread=thread, key=key)
    assert retry.status_code == 200
    assert len(state(thread=thread)["thread"]["handoffs"]) == 1


# --- threads (14) -----------------------------------------------------------------------


def test_new_key_same_thread_resumes(client, state):
    thread = new_id()
    first = post(client, body(objective="First transfer."), thread=thread)
    second = post(client, body(objective="Second transfer."), thread=thread)
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()  # same local continuation
    assert len(state(thread=thread)["thread"]["handoffs"]) == 2


def test_users_and_deployments_are_isolated(client, state):
    thread, key = new_id(), new_id()
    a = post(client, body(objective="User A task."), cred="alpha-a", thread=thread, key=key)
    b = post(client, body(objective="User B task."), cred="alpha-b", thread=thread, key=key)
    x = post(client, body(objective="Other deployment task."), cred="xray-a", thread=thread, key=key)
    assert a.status_code == b.status_code == x.status_code == 200
    urls = {a.json()["redirect_url"], b.json()["redirect_url"], x.json()["redirect_url"]}
    assert len(urls) == 3
    for cred in ("alpha-a", "alpha-b", "xray-a"):
        assert len(state(cred, thread=thread)["thread"]["handoffs"]) == 1


# --- client binding (6, 13.2) -------------------------------------------------------------


def test_client_binding(client, state):
    before = state()["totals"]
    # Valid credential for alpha-agent asserting another configured client: confused deputy.
    assert_problem(post(client, body(), client_id="xray-agent", origin=XRAY), 403, "client-binding-forbidden")
    # Own client ID with another configured client's origin.
    assert_problem(post(client, body(), origin=XRAY), 403, "client-binding-forbidden")
    # Unknown origin (the examples document's attacker.example case).
    assert_problem(post(client, body(), origin="https://attacker.example"), 422, "unknown-client")
    assert_problem(post(client, body(), client_id="unknown-agent"), 422, "unknown-client")
    # Malformed origin.
    assert_problem(post(client, body(), origin=ALPHA + "/"), 400, "invalid-header")
    assert state()["totals"] == before


def test_origin_with_default_port_is_normalized(client):
    assert post(client, body(), origin="https://ALPHA.example:443").status_code == 200


def test_authentication_required(client):
    response = post(client, body(), omit=("Authorization",))
    assert_problem(response, 401, "unauthenticated")


# --- validation (8, 12) -----------------------------------------------------------------


@pytest.mark.parametrize(
    "header_args",
    [
        {"omit": ("Handoff-Thread-Id",)},
        {"thread": "has space"},
        {"thread": "x" * 256},
        {"omit": ("Idempotency-Key",)},
        {"key": "not-a-uuid"},
        {"key": '"2e6e1ec5-3f55-4e16-a4de-ef8d54154cce"'},
        {"omit": ("Handoff-Client-Id",)},
        {"omit": ("Handoff-Client-Origin",)},
    ],
)
def test_invalid_headers(client, state, header_args):
    before = state()["totals"]
    assert_problem(post(client, body(), **header_args), 400, "invalid-header")
    assert state()["totals"] == before


def test_media_type_and_body_errors(client, state):
    before = state()["totals"]
    assert_problem(post(client, body(), content_type="text/plain"), 415)
    assert_problem(post(client, body(), content_type=None), 415)
    assert_problem(post(client, body(), content_type="application/json; charset=utf-16"), 415)
    assert_problem(post(client, None, raw=b"{not json"), 400, "malformed-json")
    assert_problem(post(client, None, raw=b'{"context": NaN}'), 400, "malformed-json")
    assert_problem(post(client, None, raw=b'{"context": {"objective": "\\ud800"}}'), 400, "malformed-json")
    assert_problem(post(client, None, raw=b"\xff\xfe{}"), 400, "malformed-json")
    assert_problem(post(client, None, raw=b"[" * 100_000), 400, "malformed-json")
    assert state()["totals"] == before


def test_body_size_limit(tmp_path):
    config = make_config(tmp_path, max_request_bytes=1_000)
    with TestClient(create_app(config), base_url=RECEIVER) as c:
        assert_problem(post(c, body(objective="x" * 2_000)), 413, "too-large")


@pytest.mark.parametrize(
    "document",
    [
        {"context": {"objective": "x", "conversation": None, "resources": []}},
        {"context": {"objective": "   ", "conversation": [], "resources": []}},
        {"context": {"objective": "x", "conversation": [], "resources": [{"name": "a.txt"}]}},
        {"context": {"objective": "x", "conversation": [{"role": "system", "content": []}], "resources": []}},
        {"no_context": True},
    ],
)
def test_schema_violations_are_422(client, state, document):
    before = state()["totals"]
    assert_problem(post(client, document), 422, "invalid-request")
    assert state()["totals"] == before


def test_invalid_base64_rejects_whole_transfer(client, state):
    before = state()["totals"]
    resources = [inline_text("ok.txt", "fine"), {"name": "bad.pdf", "blob": {
        "type": "inline_blob", "mime_type": "application/pdf", "data": "not base64!"}}]
    problem = assert_problem(post(client, body(resources=resources)), 422, "invalid-request")
    assert problem["errors"][0]["pointer"] == "/context/resources/1/blob"
    assert problem["detail"].startswith("context.resources[1].blob")
    assert state()["totals"] == before


@pytest.mark.parametrize("block", [
    {"type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png"},
    {"type": "audio", "data": "AAAA", "mimeType": "audio/wav"},
    {"type": "tool_use", "id": "t1", "name": "search", "input": {}},
    {"type": "tool_result", "toolUseId": "t1", "content": []},
    {"type": "video", "url": "https://alpha.example/v"},
])
def test_unsupported_content_block_is_422(client, state, block):
    before = state()["totals"]
    document = body(conversation=[{"role": "assistant", "content": [{"type": "text", "text": "x"}, block]}])
    assert_problem(post(client, document), 422, "unsupported-content-block")
    assert state()["totals"] == before


def test_limits(client, state):
    before = state()["totals"]
    assert_problem(post(client, body(resources=[inline_text("a", "x")] * 5001)), 413, "too-large")
    assert state()["totals"] == before


def test_whitespace_only_resource_name_is_rejected(client):
    assert_problem(post(client, body(resources=[inline_text("   ", "x")])), 422, "invalid-request")


def test_remote_resource_from_unconfigured_origin(client, state):
    before = state()["totals"]
    resource = {"name": "a.pdf", "blob": {"type": "remote", "url": "https://alpha.example/a.pdf"}}
    assert_problem(post(client, body(resources=[resource])), 422, "resource-origin-not-allowed")
    assert state()["totals"] == before


def test_errors_do_not_echo_content(client):
    marker = "SECRET-MARKER-7f3a"
    resources = [{"name": marker, "blob": {"type": "inline_blob", "mime_type": "text/plain", "data": marker + "!"}}]
    response = post(client, body(objective=marker, resources=resources))
    assert response.status_code == 422
    assert marker not in response.text
    assert TOKENS["alpha-a"] not in response.text


def test_method_not_allowed_is_problem_json(client):
    assert_problem(client.get(HANDOFF), 405)


# --- continuation page (9, 13.3) -----------------------------------------------------------


def test_continuation_page(client):
    thread = new_id()
    document = body(objective="<script>alert(1)</script> Review clause 8.",
                    resources=[inline_text("../../etc/notes.txt", "Note <b>bold</b>")])
    redirect = post(client, document, thread=thread).json()["redirect_url"]
    path = redirect.removeprefix(RECEIVER)
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"Authorization": f"Bearer {TOKENS['alpha-b']}"}).status_code == 404
    page = client.get(path, headers={"Authorization": f"Bearer {TOKENS['alpha-a']}"})
    assert page.status_code == 200
    assert "untrusted" in page.text
    assert "<script>" not in page.text and "&lt;script&gt;" in page.text
    assert "notes.txt" in page.text and "../" not in page.text
    assert "default-src 'none'" in page.headers["content-security-policy"]
    # The same user through another client may open it too: it belongs to the user.
    assert client.get(path, headers={"Authorization": f"Bearer {TOKENS['xray-a']}"}).status_code == 200


# --- settings -------------------------------------------------------------------------------


def test_lenient_input_accepts_two_extensions_and_nothing_else(tmp_path):
    """input_leniency = "lenient": the other reading of section 2 (docs/FINDINGS.md, F7)."""
    unpadded = {"name": "a.bin", "blob": {"type": "inline_blob", "mime_type": "application/octet-stream",
                                          "data": "U3ludGhldGljIHRlc3Q"}}
    with TestClient(create_app(make_config(tmp_path, input_leniency="lenient")), base_url=RECEIVER) as c:
        assert post(c, body(), thread="t" * 256).status_code == 200
        assert_problem(post(c, body(), thread="t" * 1025), 400, "invalid-header")
        assert_problem(post(c, body(), thread="has space"), 400, "invalid-header")
        thread = new_id()
        assert post(c, body(resources=[unpadded]), thread=thread).status_code == 200
        view = c.get("/_ahp-test/state", params={"thread_id": thread},
                     headers={"Authorization": f"Bearer {TOKENS['alpha-a']}"}).json()
        assert view["thread"]["handoffs"][0]["resources"][0]["blob_sha256"] == sha256(b"Synthetic test")
        broken = dict(unpadded, blob=dict(unpadded["blob"], data="not base64!"))
        assert_problem(post(c, body(resources=[broken])), 422, "invalid-request")


def test_strict_input_is_the_default(client):
    unpadded = {"name": "a.bin", "blob": {"type": "inline_blob", "mime_type": "application/octet-stream",
                                          "data": "U3ludGhldGljIHRlc3Q"}}
    assert_problem(post(client, body(resources=[unpadded])), 422, "invalid-request")
    assert_problem(post(client, body(), thread="t" * 256), 400, "invalid-header")


def test_defects_are_off_by_default_and_must_be_known(tmp_path, config):
    assert config.faults == frozenset()
    with pytest.raises(ValueError, match="unknown faults"):
        make_config(tmp_path, faults=frozenset({"no-such-defect"}))


def test_config_from_toml(tmp_path, monkeypatch):
    monkeypatch.setenv("T_ALPHA", "synthetic-alpha-token")
    monkeypatch.setenv("T_FILES", "synthetic-files-token")
    path = tmp_path / "conf" / "receiver.toml"
    path.parent.mkdir()
    path.write_text(
        'public_origin = "https://127.0.0.1:8443"\ndatabase = "data/beta.sqlite3"\nfetch_ca_file = "ca.pem"\n'
        '[[credentials]]\nid = "alpha"\ntoken_env = "T_ALPHA"\nuser = "u"\ntenant = "t"\n'
        'client_id = "alpha-agent"\nclient_origin = "https://alpha.example"\n'
        'resource_origins = ["https://files.alpha.example"]\n'
        '[[resource_sources]]\norigin = "https://files.alpha.example"\ntoken_env = "T_FILES"\n',
        encoding="utf-8",
    )
    from ahp_kit.receiver import ReceiverConfig, token_digest

    loaded = ReceiverConfig.from_toml(path)
    assert loaded.database == str(path.parent / "data/beta.sqlite3")
    assert loaded.fetch_ca_file == str(path.parent / "ca.pem")
    assert loaded.credentials[0].token_sha256 == token_digest("synthetic-alpha-token")
    assert loaded.resource_sources[0].token == "synthetic-files-token"
    assert "synthetic" not in repr(loaded)
    monkeypatch.delenv("T_FILES")
    with pytest.raises(ValueError, match="T_FILES"):
        ReceiverConfig.from_toml(path)
