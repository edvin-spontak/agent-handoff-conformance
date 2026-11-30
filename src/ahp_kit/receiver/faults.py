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
    "accept-any-token": "treats every request as authenticated, with or without a valid bearer token",
    "no-client-binding": "accepts any Handoff-Client-Id and Handoff-Client-Origin from a caller with a valid credential",
    "client-id-only-binding": "compares only Handoff-Client-Id with the credential, not the origin",
    "prefix-origin-match": "compares Handoff-Client-Origin with an unsafe prefix match",
    "optional-idempotency-key": "processes a request that has no Idempotency-Key",
    "ignore-idempotency": "processes every request as new, even with a known idempotency key",
    "no-conflict-check": "returns the stored result for a reused key even when the request differs (no 409)",
    "unscoped-keys": "does not scope idempotency keys by user and credential",
    "shared-threads": "looks threads up without the user, so equal thread IDs of different users merge",
    "http-redirect-url": "returns an http:// redirect URL",
    "lenient-base64": "accepts inline base64 with characters outside the RFC 4648 alphabet",
    "accept-unsupported-blocks": "answers 200 for MCP blocks it does not support",
    "leaky-errors": "repeats transferred content in error responses",
    "partial-resources": "drops a remote resource that cannot be fetched and stores the rest",
    "no-origin-allowlist": "fetches remote resources from any HTTPS origin",
    "no-internal-address-check": "fetches from loopback and private addresses without an explicit exception",
    "unchecked-redirects": "follows resource redirects without re-checking origin and address",
    "forward-sender-token": "forwards the sender's bearer token to the resource host",
    "no-size-limit": "enforces no size limit on remote or decoded inline content",
    "no-total-timeout": "applies a timeout to each read of a remote download, but no total timeout",
    "trust-asserted-media-type": "stores remote content under the media type the sender asserted, "
                                 "whatever the resource host answered",
}

SENDER_FAULTS: dict[str, str] = {
    "sender-new-key-on-retry": "uses a new idempotency key for each retry",
    "sender-reuses-key": "uses one idempotency key for every transfer",
    "sender-omits-client-origin": "sends the handoff without the Handoff-Client-Origin header",
    "sender-skips-url-check": "accepts a redirect URL with any scheme, with or without user information",
    "sender-trusts-any-redirect": "accepts a redirect URL on any HTTPS origin",
    "sender-accepts-foreign-endpoint": "uses a discovered endpoint on any origin",
}

# setting -> (default reading, alternative reading)
VARIANTS: dict[str, tuple[str, str]] = {
    "fingerprint_mode": ("semantic", "canonical-json"),
    "key_case": ("normalize", "strict"),
    "origin_spelling": ("normalize", "strict"),
    "representation_failure": ("reject", "keep-valid"),
    "foreign_thread": ("separate", "conflict"),
    "whitespace_names": ("reject", "accept"),
    "input_leniency": ("strict", "lenient"),
}
