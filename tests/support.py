"""Shared helpers for the unit tests. All tokens and payloads here are fake test data."""

from __future__ import annotations

import base64
import hashlib
import uuid
from pathlib import Path
from typing import Any

from ahp_kit.receiver import Credential, ReceiverConfig, token_digest

RECEIVER = "https://beta.example"
ALPHA = "https://alpha.example"
XRAY = "https://xray.example"

TOKENS = {
    "alpha-a": "test-token-alpha-user-a",
    "alpha-b": "test-token-alpha-user-b",
    "xray-a": "test-token-xray-user-a",
}
CLIENTS = {
    "alpha-a": ("alpha-agent", ALPHA),
    "alpha-b": ("alpha-agent", ALPHA),
    "xray-a": ("xray-agent", XRAY),
}


def make_config(tmp_path: Path, **overrides: Any) -> ReceiverConfig:
    credentials = (
        Credential(id="alpha-a", token_sha256=token_digest(TOKENS["alpha-a"]), user="user-a",
                   tenant="tenant-1", client_id="alpha-agent", client_origin=ALPHA),
        Credential(id="alpha-b", token_sha256=token_digest(TOKENS["alpha-b"]), user="user-b",
                   tenant="tenant-1", client_id="alpha-agent", client_origin=ALPHA),
        Credential(id="xray-a", token_sha256=token_digest(TOKENS["xray-a"]), user="user-a",
                   tenant="tenant-1", client_id="xray-agent", client_origin=XRAY),
    )
    values: dict[str, Any] = {
        "public_origin": RECEIVER,
        "database": str(tmp_path / "receiver.sqlite3"),
        "inspection_endpoint": True,
        "credentials": credentials,
    }
    values.update(overrides)
    return ReceiverConfig(**values)


def new_id() -> str:
    return str(uuid.uuid4())


def headers(
    cred: str = "alpha-a",
    *,
    thread: str | None = None,
    key: str | None = None,
    client_id: str | None = None,
    origin: str | None = None,
    content_type: str | None = "application/json",
    omit: tuple[str, ...] = (),
) -> dict[str, str]:
    default_id, default_origin = CLIENTS[cred]
    out = {
        "Authorization": f"Bearer {TOKENS[cred]}",
        "Accept": "application/json, application/problem+json",
        "Handoff-Thread-Id": thread or new_id(),
        "Handoff-Client-Id": client_id or default_id,
        "Handoff-Client-Origin": origin or default_origin,
        "Idempotency-Key": key or new_id(),
    }
    if content_type is not None:
        out["Content-Type"] = content_type
    for name in omit:
        out.pop(name, None)
    return out


def text_message(role: str, text: str, *, single: bool = False) -> dict[str, Any]:
    block = {"type": "text", "text": text}
    return {"role": role, "content": block if single else [block]}


def inline_text(name: str, data: str, mime: str = "text/plain; charset=utf-8") -> dict[str, Any]:
    return {"name": name, "text": {"type": "inline_text", "mime_type": mime, "data": data}}


def inline_blob(name: str, raw: bytes, mime: str = "application/octet-stream") -> dict[str, Any]:
    return {"name": name, "blob": {"type": "inline_blob", "mime_type": mime, "data": base64.b64encode(raw).decode()}}


def body(
    objective: str = "Compare the termination clauses in the two test agreements.",
    conversation: list[dict[str, Any]] | None = None,
    resources: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {"context": {"objective": objective, "conversation": conversation or [], "resources": resources or []}}


def sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()
