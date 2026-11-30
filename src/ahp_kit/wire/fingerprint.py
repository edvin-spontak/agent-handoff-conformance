"""Request fingerprint for idempotency (section 11.3).

Section 11.3 lets an implementation "hash canonical JSON or compare a validated
semantic representation". This kit uses the semantic representation, as the
receiver pseudocode in the examples document does (``hash_semantic_request``):

* the body is validated first, so unknown members (which 5.2 says to ignore)
  are not part of the fingerprint,
* ``content`` is always a list, so the single-block and array forms count as
  the same message,
* absent optional members and explicit ``null`` count as the same,
* resources are sorted, because 8.6 says resource order has no protocol meaning.

Another conforming receiver may hash the raw JSON instead and then answer 409
to a retry that differs only in these ways. docs/FINDINGS.md has the details.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .models import HandoffContext


def canonical_json(value: Any) -> bytes:
    """Deterministic JSON bytes: sorted keys, no insignificant whitespace, UTF-8."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def semantic_package(context: HandoffContext) -> dict[str, Any]:
    """The validated handoff package in a form where equal meaning gives equal bytes."""
    data = context.model_dump(mode="json", by_alias=True)
    data["resources"] = sorted(data["resources"], key=canonical_json)
    return data


def request_fingerprint(
    *,
    target: dict[str, str],
    thread_id: str,
    client_id: str,
    client_origin: str,
    context: HandoffContext,
    version: str = "v1",
    operation: str = "handoff.create",
) -> str:
    """SHA-256 over everything 11.3 lists, without transport fields or credentials."""
    payload = {
        "version": version,
        "operation": operation,
        "target": target,
        "thread_id": thread_id,
        "client_id": client_id,
        "client_origin": client_origin,
        "package": semantic_package(context),
    }
    return hashlib.sha256(canonical_json(payload)).hexdigest()
