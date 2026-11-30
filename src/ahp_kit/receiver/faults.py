"""Deliberate defects for the meta-test, and alternative readings of the specification.

Faults are switched off by default. The meta-test switches on one at a time
and checks that the conformance suite catches it: proof that the suite finds
real violations and does not only pass its own reference.

Alternative readings ("variants") are not defects. Where the specification
allows more than one behaviour, the reference implements both, and the
variant run shows that each one passes every MUST test. See docs/FINDINGS.md.
"""

from __future__ import annotations

RECEIVER_FAULTS: dict[str, str] = {
    "ignore-idempotency": "processes every request as new, even with a known idempotency key",
    "no-conflict-check": "returns the stored result for a reused key even when the request differs (no 409)",
    "unscoped-keys": "does not scope idempotency keys by user and credential",
    "shared-threads": "looks threads up without the user, so equal thread IDs of different users merge",
    "client-id-only-binding": "compares only Handoff-Client-Id with the credential, not the origin",
    "http-redirect-url": "returns an http:// redirect URL",
    "partial-resources": "drops a remote resource that cannot be fetched and stores the rest",
    "unchecked-redirects": "follows resource redirects without re-checking origin and address",
    "lenient-base64": "accepts inline base64 that breaks RFC 4648 section 4",
    "accept-unsupported-blocks": "answers 200 for MCP blocks it does not support",
    "forward-sender-token": "forwards the sender's bearer token to the resource host",
    "no-size-limit": "reads remote resources without a size limit",
    "leaky-errors": "repeats transferred content in error responses",
}

SENDER_FAULTS: dict[str, str] = {
    "sender-new-key-on-retry": "uses a new idempotency key for each retry",
    "sender-trusts-any-redirect": "accepts a redirect URL on any HTTPS origin",
    "sender-accepts-foreign-endpoint": "uses a discovered endpoint on any origin",
}

# field name -> (default reading, alternative reading)
VARIANTS: dict[str, tuple[str, str]] = {
    "fingerprint_mode": ("semantic", "canonical-json"),
    "key_case": ("normalize", "strict"),
    "origin_spelling": ("normalize", "strict"),
    "representation_failure": ("reject", "keep-valid"),
    "whitespace_names": ("reject", "accept"),
    "foreign_thread": ("separate", "conflict"),
}
