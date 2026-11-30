"""Synthetic handoff packages for the conformance tests.

Every string here is artificial test data. Reports may show it; nothing in it
is real user content.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any

OBJECTIVE = "Synthetic test objective: compare the termination clauses of test agreements A and B."


def sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def package(
    objective: str = OBJECTIVE,
    conversation: list[dict[str, Any]] | None = None,
    resources: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {"context": {"objective": objective, "conversation": conversation or [], "resources": resources or []}}


def text_message(role: str, text: str, *, single: bool = False) -> dict[str, Any]:
    block = {"type": "text", "text": text}
    return {"role": role, "content": block if single else [block]}


def inline_text(name: str, data: str, mime: str = "text/plain; charset=utf-8") -> dict[str, Any]:
    return {"name": name, "text": {"type": "inline_text", "mime_type": mime, "data": data}}


def inline_blob(name: str, raw: bytes, mime: str = "application/octet-stream") -> dict[str, Any]:
    return {
        "name": name,
        "blob": {"type": "inline_blob", "mime_type": mime, "data": base64.b64encode(raw).decode("ascii")},
    }


CONVERSATION = [
    text_message("user", "Synthetic message 1: which test agreement has the broader termination right?"),
    text_message("assistant", "Synthetic message 2: agreement A appears broader, pending a check."),
    text_message("user", "Synthetic message 3: please check agreement A in the receiving product."),
]

BLOB_BYTES = b"%PDF-1.4\n% synthetic test file, not a real document\n"

# inline_blob data with characters outside the base64 alphabet of RFC 4648 section 4 (8.6).
# RFC 4648 section 3.3 requires implementations to reject such data.
NON_ALPHABET_BASE64 = {
    "non-alphabet characters": "not base64!",
    "line break": "U3ludGhldGlj\nIHRlc3Q=",
    "embedded space": "U3ludGhldGlj IHRlc3Q=",
    "data-URL prefix": "data:application/pdf;base64,U3ludGhldGljIHRlc3Q=",
    "URL-safe alphabet": "U3ludGhldGljIHRlc3Q-_w==",
}

# Valid base64 of b"Synthetic test" without its "=" padding. 8.6 requires the padding from senders;
# RFC 4648 does not require decoders to reject its absence.
UNPADDED_BASE64 = "U3ludGhldGljIHRlc3Q"
UNPADDED_BASE64_BYTES = b"Synthetic test"

# MCP 2025-11-25 sampling blocks beyond text (8.5).
RICH_BLOCKS = {
    "image": {"type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png"},
    "audio": {"type": "audio", "data": "UklGRgAAAAA=", "mimeType": "audio/wav"},
    "tool_use": {"type": "tool_use", "id": "synthetic-tool-1", "name": "search", "input": {"query": "synthetic"}},
    "tool_result": {"type": "tool_result", "toolUseId": "synthetic-tool-1", "content": [{"type": "text", "text": "synthetic result"}]},
}
