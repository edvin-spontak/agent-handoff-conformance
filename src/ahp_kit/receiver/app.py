"""The reference receiver as a FastAPI application.

Request handling follows the conceptual order of section 10:

1. authenticate (401),
2. check that the credential may assert the client ID and origin (403/422),
3. validate headers, media type, size, JSON and schema (400/413/415/422),
4. and 5. take the scoped idempotency key and compare fingerprints (409),
6. to 10. resolve the thread, store package and resources, commit atomically,
11. return ``200`` with ``redirect_url``.

Nothing from the request body is ever written to logs or error responses.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from functools import partial
from typing import Any
from urllib.parse import urlsplit

import anyio
from fastapi import FastAPI, Request
from pydantic import ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import HTMLResponse, JSONResponse, Response

from ..wire.fingerprint import canonical_json, request_fingerprint
from ..wire.headers import (
    CLIENT_ID_HEADER,
    CLIENT_ORIGIN_HEADER,
    IDEMPOTENCY_KEY_HEADER,
    THREAD_ID_HEADER,
    HeaderError,
    parse_client_origin,
    parse_idempotency_key,
    validate_client_id,
    validate_thread_id,
)
from ..wire.limits import WELL_KNOWN_PATH
from ..wire.models import HandoffRequest, LimitExceeded, UnknownTypeError, format_loc, json_pointer
from .auth import Principal, authenticate, check_client_binding
from .config import ReceiverConfig
from .continuation import PAGE_HEADERS, load_continuation, render_continuation
from .errors import Problem, problem_response
from .idempotency import IdempotencyBusy, IdempotencyConflict, Scope, run_once
from .resources import Fetcher, MaterializedResource, check_resource_policy, materialize
from .store import Store
from .threads import find_or_create_thread

HANDOFF_PATH = "/api/ahp/v1/handoffs"
CONTINUE_PATH = "/continue/{continuation_id}"
INSPECTION_PATH = "/_ahp-test/state"

SUPPORTED_BLOCK_TYPES = frozenset({"text"})
LENIENT_THREAD_ID_CHARS = 1024  # with input_leniency = "lenient" (section 2 allows accepting more)

log = logging.getLogger("ahp_kit.receiver")


def continuation_id_from_url(url: str) -> str:
    """The ID inside one of this receiver's own continuation URLs.

    Only the application that issued the URL may read it this way. A sender
    treats a redirect URL as opaque (section 9).
    """
    return urlsplit(url).path.rsplit("/", 1)[-1]


def _short_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _single_header(request: Request, name: str) -> str:
    values = request.headers.getlist(name)
    if not values:
        raise Problem(400, "invalid-header", "Invalid header", f"{name} is required.", extra={"header": name})
    if len(values) > 1:
        raise Problem(400, "invalid-header", "Invalid header", f"{name} must appear once.", extra={"header": name})
    return values[0]


def _bearer(request: Request) -> str | None:
    value = request.headers.get("authorization", "")
    return value[7:].strip() if value.lower().startswith("bearer ") else None


def _header_problem(exc: HeaderError) -> Problem:
    return Problem(400, "invalid-header", "Invalid header", str(exc), extra={"header": exc.header})


def _check_content_type(request: Request) -> None:
    raw = request.headers.get("content-type")
    if raw is None:
        raise Problem(415, "unsupported-media-type", "Unsupported media type", "Content-Type must be application/json.")
    media_type, *params = [p.strip() for p in raw.split(";")]
    if media_type.lower() != "application/json":
        raise Problem(415, "unsupported-media-type", "Unsupported media type", "Content-Type must be application/json.")
    for param in params:
        name, _, value = param.partition("=")
        if name.strip().lower() == "charset" and value.strip().strip('"').lower() not in ("utf-8", "utf8"):
            raise Problem(415, "unsupported-media-type", "Unsupported media type", "JSON must be encoded as UTF-8.")


async def _read_body(request: Request, limit: int) -> bytes:
    too_large = Problem(413, "too-large", "Content too large", f"The request body exceeds {limit} bytes.")
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise too_large
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise too_large
        chunks.append(chunk)
    return b"".join(chunks)


def _reject_constant(name: str) -> Any:
    raise ValueError(f"invalid JSON constant {name}")


def _parse_json(body: bytes) -> Any:
    malformed = Problem(400, "malformed-json", "Malformed JSON", "The body is not valid UTF-8 JSON.")
    try:
        text = body.decode("utf-8")
        if text.startswith("\ufeff"):
            text = text[1:]
        document = json.loads(text, parse_constant=_reject_constant)
        # Lone surrogates ("\ud800") parse in Python but are not valid Unicode text.
        json.dumps(document, ensure_ascii=False).encode("utf-8")
    except (UnicodeError, ValueError, RecursionError):
        raise malformed from None
    return document


def _validation_problem(exc: ValidationError) -> Problem:
    errors = exc.errors(include_url=False, include_input=False)
    listed = []
    status, slug, title = 422, "invalid-request", "Invalid handoff request"
    for error in errors:
        cause = (error.get("ctx") or {}).get("error")
        message = str(error.get("msg", "invalid value")).removeprefix("Value error, ")
        listed.append({"pointer": json_pointer(error["loc"]), "detail": message, "where": format_loc(error["loc"])})
        if isinstance(cause, LimitExceeded):
            status, slug, title = 413, "too-large", "Content too large"
        elif isinstance(cause, UnknownTypeError) and "conversation" in error["loc"] and status != 413:
            slug, title = "unsupported-content-block", "Unsupported content block"
    first = listed[0]
    detail = f"{first.pop('where') or '(body)'}: {first['detail']}"
    for item in listed[1:]:
        item.pop("where")
    return Problem(status, slug, title, detail, extra={"errors": listed[:20]})


def _check_conversation_policy(request_model: HandoffRequest, config: ReceiverConfig) -> None:
    conversation = request_model.context.conversation
    if len(conversation) > config.max_messages:
        raise Problem(413, "too-large", "Content too large", f"More than {config.max_messages} messages.")
    for m_index, message in enumerate(conversation):
        for b_index, block in enumerate(message.content):
            if block.type not in SUPPORTED_BLOCK_TYPES and "accept-unsupported-blocks" not in config.faults:
                raise Problem(
                    422,
                    "unsupported-content-block",
                    "Unsupported content block",
                    f"context.conversation[{m_index}].content[{b_index}] is a '{block.type}' block; "
                    "this receiver supports text blocks only.",
                )
    if len(request_model.context.resources) > config.max_resources:
        raise Problem(413, "too-large", "Content too large", f"More than {config.max_resources} resources.")


def _conversation_json(request_model: HandoffRequest) -> str:
    messages = []
    for message in request_model.context.conversation:
        messages.append(
            {
                "role": message.role,
                "content": [block.model_dump(mode="json", by_alias=True) for block in message.content],
            }
        )
    return json.dumps(messages, ensure_ascii=False)


def _store_handoff(
    conn: Any,
    prepared: list[MaterializedResource],
    *,
    config: ReceiverConfig,
    principal: Principal,
    thread_id: str,
    objective: str,
    conversation_json: str,
) -> tuple[dict[str, Any], int]:
    now = time.time()
    if config.foreign_thread == "conflict":
        # Alternative reading of 12 ("wrong return deployment, or incompatible thread ownership").
        other = conn.execute(
            "SELECT 1 FROM threads WHERE tenant = ? AND user_id = ? AND thread_id = ? "
            "AND NOT (remote_client_id = ? AND remote_origin = ?)",
            (principal.tenant, principal.user, thread_id, principal.client_id, principal.client_origin),
        ).fetchone()
        if other is not None:
            raise Problem(409, "thread-ownership-conflict", "Thread belongs to another integration",
                          "This thread ID is already used with another client deployment.")
    thread = find_or_create_thread(
        conn,
        tenant=principal.tenant,
        user=principal.user,
        remote_client_id=principal.client_id,
        remote_origin=principal.client_origin,
        thread_id=thread_id,
        now=now,
        any_user="shared-threads" in config.faults,
    )
    cursor = conn.execute(
        "INSERT INTO handoffs (thread_pk, direction, objective, conversation_json, created_at) "
        "VALUES (?, 'received', ?, ?, ?)",
        (thread.pk, objective, conversation_json, now),
    )
    handoff_pk = cursor.lastrowid
    assert handoff_pk is not None
    for res in prepared:
        conn.execute(
            "INSERT INTO resources (handoff_pk, position, name, display_name, description, blob_mime, "
            "blob_data, blob_sha256, text_mime, text_data, text_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                handoff_pk,
                res.position,
                res.name,
                res.display_name,
                res.description,
                res.blob_mime,
                res.blob_data,
                res.blob_sha256,
                res.text_mime,
                res.text_data,
                res.text_sha256,
            ),
        )
    base = config.public_origin
    if "http-redirect-url" in config.faults:
        base = base.replace("https://", "http://", 1)  # deliberate defect for the meta-test
    redirect_url = f"{base}/continue/{thread.continuation_id}"
    return {"redirect_url": redirect_url}, handoff_pk


def _inspection_state(store: Store, principal: Principal, thread_id: str | None) -> dict[str, Any]:
    with store.reader() as conn:
        totals = {
            "threads": conn.execute("SELECT count(*) FROM threads").fetchone()[0],
            "handoffs": conn.execute("SELECT count(*) FROM handoffs WHERE direction = 'received'").fetchone()[0],
            "resources": conn.execute("SELECT count(*) FROM resources").fetchone()[0],
            "idempotency_records": conn.execute(
                "SELECT count(*) FROM idempotency WHERE state = 'succeeded'"
            ).fetchone()[0],
        }
        thread_view = None
        if thread_id is not None:
            row = conn.execute(
                "SELECT pk, continuation_id FROM threads WHERE tenant = ? AND user_id = ? "
                "AND remote_client_id = ? AND remote_origin = ? AND thread_id = ?",
                (principal.tenant, principal.user, principal.client_id, principal.client_origin, thread_id),
            ).fetchone()
            if row is not None:
                handoffs = []
                for h in conn.execute(
                    "SELECT pk, objective, conversation_json FROM handoffs WHERE thread_pk = ? ORDER BY pk",
                    (row["pk"],),
                ):
                    conversation = json.loads(h["conversation_json"])
                    resources = [
                        {
                            "name": r["name"],
                            "blob_mime": r["blob_mime"],
                            "blob_sha256": r["blob_sha256"],
                            "text_mime": r["text_mime"],
                            "text_sha256": r["text_sha256"],
                        }
                        for r in conn.execute(
                            "SELECT name, blob_mime, blob_sha256, text_mime, text_sha256 FROM resources "
                            "WHERE handoff_pk = ? ORDER BY position",
                            (h["pk"],),
                        )
                    ]
                    handoffs.append(
                        {
                            "objective_sha256": hashlib.sha256(h["objective"].encode("utf-8")).hexdigest(),
                            "messages": [
                                {
                                    "role": m["role"],
                                    "text_sha256": hashlib.sha256(
                                        "\n".join(b.get("text", "") for b in m["content"]).encode("utf-8")
                                    ).hexdigest(),
                                }
                                for m in conversation
                            ],
                            "resources": resources,
                        }
                    )
                thread_view = {"continuation_id": row["continuation_id"], "handoffs": handoffs}
        return {"totals": totals, "thread": thread_view}


def create_app(config: ReceiverConfig) -> FastAPI:
    store = Store(config.database)
    store.init()
    fetcher = Fetcher(config)

    app = FastAPI(title="AHP v1 reference receiver", openapi_url=None, docs_url=None, redoc_url=None)
    app.state.config = config
    app.state.store = store

    @app.exception_handler(Problem)
    async def _on_problem(_request: Request, exc: Problem) -> Response:
        return problem_response(exc)

    @app.exception_handler(StarletteHTTPException)
    async def _on_http_error(_request: Request, exc: StarletteHTTPException) -> Response:
        titles = {404: "Not found", 405: "Method not allowed"}
        slug = {404: "not-found", 405: "method-not-allowed"}.get(exc.status_code, "http-error")
        return problem_response(
            Problem(exc.status_code, slug, titles.get(exc.status_code, "HTTP error"), headers=dict(exc.headers or {}))
        )

    @app.get(WELL_KNOWN_PATH)
    async def discovery(request: Request) -> Response:
        if not config.public_discovery:
            authenticate(request.headers.get("authorization"), config)
        document = {"v1": {"handoff_endpoint_url": config.public_origin + HANDOFF_PATH}}
        return JSONResponse(document, headers={"Cache-Control": "private, no-store"})

    @app.post(HANDOFF_PATH)
    async def handoff(request: Request) -> Response:
        started = time.monotonic()
        thread_id = key = None
        try:
            # 1. authentication
            principal = authenticate(request.headers.get("authorization"), config)
            faults = config.faults
            lenient = config.input_leniency == "lenient"
            # 2. client binding
            raw_origin = _single_header(request, CLIENT_ORIGIN_HEADER)
            if "prefix-origin-match" in faults and raw_origin.startswith(principal.client_origin):
                raw_origin = principal.client_origin  # deliberate defect: an unsafe prefix match
            try:
                client_id = validate_client_id(_single_header(request, CLIENT_ID_HEADER))
                client_origin = parse_client_origin(raw_origin, strict=config.origin_spelling == "strict").serialize()
            except HeaderError as exc:
                raise _header_problem(exc) from None
            check_client_binding(principal, client_id, client_origin, config)
            # 3. headers, media type, size, JSON, schema, receiver limits
            if "optional-idempotency-key" in faults and IDEMPOTENCY_KEY_HEADER not in request.headers:
                raw_key = str(uuid.uuid4())  # deliberate defect: the request is processed without idempotency
            else:
                raw_key = _single_header(request, IDEMPOTENCY_KEY_HEADER)
            try:
                thread_id = validate_thread_id(
                    _single_header(request, THREAD_ID_HEADER), max_chars=LENIENT_THREAD_ID_CHARS if lenient else 255
                )
                key = parse_idempotency_key(raw_key, require_lowercase=config.key_case == "strict")
            except HeaderError as exc:
                raise _header_problem(exc) from None
            _check_content_type(request)
            body = await _read_body(request, config.max_request_bytes)
            document = _parse_json(body)
            try:
                request_model = HandoffRequest.model_validate(
                    document,
                    context={"lenient_base64": "lenient-base64" in faults, "accept_unpadded_base64": lenient},
                )
            except ValidationError as exc:
                problem = _validation_problem(exc)
                if "leaky-errors" in faults:  # deliberate defect for the meta-test
                    problem.detail = f"{problem.detail} Received: {json.dumps(document)[:300]}"
                raise problem from None
            _check_conversation_policy(request_model, config)
            allowed = {s.origin: s for s in config.resource_sources if s.origin in principal.resource_origins}
            check_resource_policy(list(request_model.context.resources), allowed, config)
            # 4. to 11.
            unscoped = "unscoped-keys" in faults
            scope = Scope(
                deployment=config.deployment,
                tenant=principal.tenant,
                user="-" if unscoped else principal.user,
                credential_id="-" if unscoped else principal.credential_id,
                client_id=client_id,
                client_origin=client_origin,
                key=f"{key}-{uuid.uuid4()}" if "ignore-idempotency" in faults else key,
            )
            target = {"deployment": config.deployment, "tenant": principal.tenant, "user": principal.user}
            if "no-conflict-check" in faults:
                fingerprint = "deliberate defect: every request looks the same"
            elif config.fingerprint_mode == "canonical-json":
                # Alternative reading of 11.3: hash the complete body as canonical JSON, unknown members included.
                fingerprint = hashlib.sha256(canonical_json(
                    {"v": "v1", "target": target, "thread_id": thread_id, "client_id": client_id,
                     "client_origin": client_origin, "body": document}
                )).hexdigest()
            else:
                fingerprint = request_fingerprint(
                    target=target,
                    thread_id=thread_id,
                    client_id=client_id,
                    client_origin=client_origin,
                    context=request_model.context,
                )
            prepare = partial(
                materialize,
                list(request_model.context.resources),
                config=config,
                fetcher=fetcher,
                allowed=allowed,
                sender_token=_bearer(request),
            )
            commit = partial(
                _store_handoff,
                config=config,
                principal=principal,
                thread_id=thread_id,
                objective=request_model.context.objective,
                conversation_json=_conversation_json(request_model),
            )
            try:
                outcome = await anyio.to_thread.run_sync(
                    partial(
                        run_once,
                        store,
                        scope,
                        fingerprint,
                        prepare=prepare,
                        commit=commit,
                        wait_seconds=config.idempotency_wait_seconds,
                        lease_seconds=config.pending_lease_seconds,
                    )
                )
            except IdempotencyConflict:
                raise Problem(
                    409,
                    "idempotency-key-reused",
                    "Idempotency key already used",
                    "The key belongs to a different handoff request. Generate a new key for a new transfer.",
                ) from None
            except IdempotencyBusy:
                raise Problem(
                    503,
                    "idempotency-busy",
                    "Same transfer still in progress",
                    "A request with this key is still being processed. Retry with the same key.",
                    headers={"Retry-After": "1"},
                ) from None
        except Problem as problem:
            _log_outcome(problem.status, problem.slug, thread_id, key, started)
            return problem_response(problem)
        except Exception as exc:  # never leak details; log only the exception type
            log.error("handoff failed unexpectedly: %s", type(exc).__name__)
            _log_outcome(500, "internal-error", thread_id, key, started)
            return problem_response(Problem(500, "internal-error", "Internal error"))
        _log_outcome(200, "replayed" if outcome.replayed else "created", thread_id, key, started)
        return JSONResponse(outcome.response, headers={"Cache-Control": "no-store"})

    @app.get(CONTINUE_PATH)
    async def continuation(continuation_id: str, request: Request) -> Response:
        principal = authenticate(request.headers.get("authorization"), config)
        view = await anyio.to_thread.run_sync(_load_view, store, continuation_id)
        if view is None or (view["tenant"], view["user"]) != (principal.tenant, principal.user):
            raise Problem(404, "not-found", "Not found")
        return HTMLResponse(render_continuation(view), headers=PAGE_HEADERS)

    if config.inspection_endpoint:

        @app.get(INSPECTION_PATH)
        async def inspection(request: Request, thread_id: str | None = None) -> Response:
            principal = authenticate(request.headers.get("authorization"), config)
            state = await anyio.to_thread.run_sync(_inspection_state, store, principal, thread_id)
            return JSONResponse(state, headers={"Cache-Control": "no-store"})

    return app


def _log_outcome(status: int, outcome: str, thread_id: str | None, key: str | None, started: float) -> None:
    log.info(
        "handoff status=%s outcome=%s thread=%s key=%s ms=%d",
        status,
        outcome,
        _short_hash(thread_id) if thread_id else "-",
        _short_hash(key) if key else "-",
        (time.monotonic() - started) * 1000,
    )


def _load_view(store: Store, continuation_id: str) -> dict[str, Any] | None:
    with store.reader() as conn:
        return load_continuation(conn, continuation_id)


__all__ = ["HANDOFF_PATH", "INSPECTION_PATH", "continuation_id_from_url", "create_app"]
