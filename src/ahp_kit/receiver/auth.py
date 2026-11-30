"""Authentication and client binding (sections 6, 10 steps 1 and 2, and 13.2).

The bearer token identifies a credential. The credential fixes the user, the
tenant, the client ID and the client origin. The two ``Handoff-Client-*``
headers are only asserted routing metadata: they must match the credential,
and matching configured strings alone is never enough.
"""

from __future__ import annotations

import hmac
import re
from dataclasses import dataclass

from .config import Credential, ReceiverConfig, token_digest
from .errors import Problem

_BEARER_RE = re.compile(r"Bearer +([A-Za-z0-9\-._~+/]+=*) *", re.IGNORECASE)


@dataclass(frozen=True)
class Principal:
    credential_id: str
    user: str
    tenant: str
    client_id: str
    client_origin: str  # RFC 6454 serialization
    resource_origins: tuple[str, ...] = ()


def _unauthenticated(error: str | None) -> Problem:
    challenge = 'Bearer realm="ahp"'
    if error:
        challenge += f', error="{error}"'
    return Problem(
        401,
        "unauthenticated",
        "Authentication required",
        "Send a valid bearer token for this receiver.",
        headers={"WWW-Authenticate": challenge},
    )


def authenticate(authorization: str | None, config: ReceiverConfig) -> Principal:
    """Resolve the credential behind an ``Authorization: Bearer`` header (401 on failure)."""
    found: Credential | None = None
    match = _BEARER_RE.fullmatch(authorization) if authorization else None
    if match is not None:
        digest = token_digest(match.group(1))
        for credential in config.credentials:  # compare against all, in constant time each
            if hmac.compare_digest(credential.token_sha256, digest):
                found = credential
    if found is None and "accept-any-token" in config.faults and config.credentials:
        found = config.credentials[0]  # deliberate defect for the meta-test
    if found is None:
        raise _unauthenticated("invalid_token" if match is not None else None)
    return Principal(
        credential_id=found.id,
        user=found.user,
        tenant=found.tenant,
        client_id=found.client_id,
        client_origin=found.client_origin,
        resource_origins=found.resource_origins,
    )


def check_client_binding(
    principal: Principal, client_id: str, client_origin: str, config: ReceiverConfig
) -> None:
    """The authenticated identity must be allowed to assert this client ID and origin.

    * both match the credential: allowed;
    * the client ID or origin is not configured at all: 422 (section 12, "asserts
      an unknown client/origin");
    * both are configured, but for another credential: 403 (a confused-deputy
      attempt, section 13.2).
    """
    if client_id == principal.client_id and client_origin == principal.client_origin:
        return
    if "no-client-binding" in config.faults:
        return  # deliberate defect for the meta-test: the two headers are believed as sent
    if "client-id-only-binding" in config.faults and client_id == principal.client_id:
        return  # deliberate defect for the meta-test
    known_ids = {c.client_id for c in config.credentials}
    known_origins = {c.client_origin for c in config.credentials}
    if client_id not in known_ids or client_origin not in known_origins:
        raise Problem(
            422,
            "unknown-client",
            "Unknown client or origin",
            "The asserted Handoff-Client-Id or Handoff-Client-Origin is not configured for this receiver.",
        )
    raise Problem(
        403,
        "client-binding-forbidden",
        "Client binding not allowed",
        "The authenticated credential may not assert this Handoff-Client-Id and Handoff-Client-Origin.",
    )
