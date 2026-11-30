"""Sender behaviour against a misbehaving receiver (sections 5.1, 7, 8, 9, 11, 13.6 and 15)."""

from __future__ import annotations

import json

import pytest

from ahp_kit.conformance.fault_receiver import Scenario
from ahp_kit.conformance.plugin import must
from ahp_kit.wire.headers import (
    HeaderError,
    parse_client_origin,
    parse_idempotency_key,
    validate_client_id,
    validate_thread_id,
)
from ahp_kit.wire.models import HandoffRequest


def _run(ctx, scenario: Scenario):
    ctx.fault.reset(scenario)
    return ctx.adapter.send(discovery_origin=ctx.fault.origin, token=ctx.token)


def _refused(ctx, outcome, what: str):
    must(not outcome.succeeded, f"the sender reported success although {what}")
    must(outcome.presented_url is None, f"the sender would present a URL although {what}")


DISCOVERY_CASES = {
    "foreign-endpoint": ("7.3", "the discovered endpoint is on an untrusted origin"),
    "http-endpoint": ("7.4", "the discovered endpoint is not HTTPS"),
    "no-v1": ("5.1", "discovery advertises no version the sender implements"),
    "redirect-untrusted": ("7.3", "discovery redirects to an untrusted origin"),
    "status-500": ("7.4", "discovery returns a non-success status"),
    "not-json": ("7.4", "discovery is not valid JSON"),
}


@pytest.mark.ahp(id="S-DISC-01", section="7.4", level="MUST",
                 title="The sender submits nothing when discovery fails or points somewhere untrusted")
@pytest.mark.parametrize("case", list(DISCOVERY_CASES))
def test_discovery_failures(sender_ctx, case):
    section, what = DISCOVERY_CASES[case]
    outcome = _run(sender_ctx, Scenario(discovery=case))
    posts = sender_ctx.fault.posts()
    must(not posts, f"{what}, yet the sender sent {len(posts)} handoff POST(s) (section {section})")
    _refused(sender_ctx, outcome, what)


@pytest.mark.ahp(id="S-POST-01", section="8.2", level="MUST",
                 title="The handoff POST carries all required headers and a valid v1 body")
def test_request_shape(sender_ctx):
    outcome = _run(sender_ctx, Scenario())
    must(outcome.succeeded, f"the normal transfer failed ({outcome.error})")
    posts = sender_ctx.fault.posts("main")
    must(len(posts) == 1, f"expected one POST, got {len(posts)}")
    headers = posts[0].headers
    must(headers.get("authorization", "").lower().startswith("bearer "), "no bearer credential (6)")
    must(headers.get("content-type", "").split(";")[0].strip() == "application/json", "Content-Type is not application/json (8.1)")
    try:
        validate_thread_id(headers.get("handoff-thread-id", ""))
        validate_client_id(headers.get("handoff-client-id", ""))
        parse_client_origin(headers.get("handoff-client-origin", ""), strict=True)
        parse_idempotency_key(headers.get("idempotency-key", ""), require_lowercase=False)
    except HeaderError as exc:
        must(False, f"a required header is missing or invalid: {exc}")
    try:
        HandoffRequest.model_validate(json.loads(posts[0].body))
    except ValueError as exc:
        must(False, f"the body is not a valid v1 package: {str(exc).splitlines()[0]}")


REDIRECT_CASES = {
    "javascript": "redirect_url uses the javascript: scheme",
    "http": "redirect_url is not HTTPS",
    "userinfo": "redirect_url contains user information",
    "untrusted-origin": "redirect_url is on an origin not configured for this receiver",
    "missing-redirect": "the success response has no redirect_url",
}


@pytest.mark.ahp(id="S-RED-01", section="13.6", level="MUST", interop=(15,), matrix=("M14",),
                 title="The sender rejects an unsafe or missing redirect URL and presents nothing")
@pytest.mark.parametrize("case", list(REDIRECT_CASES))
def test_unsafe_redirect(sender_ctx, case):
    outcome = _run(sender_ctx, Scenario(handoff=case))
    _refused(sender_ctx, outcome, REDIRECT_CASES[case])


def _same_transfer(posts, what):
    must(len(posts) >= 2, f"{what}: expected a retry, saw {len(posts)} POST(s)")
    keys = {p.headers.get("idempotency-key") for p in posts}
    must(len(keys) == 1, f"{what}: the retry used a different idempotency key (11.1)")
    bodies = {p.body_sha256 for p in posts}
    must(len(bodies) == 1, f"{what}: the retry changed the request body (11.1)")
    threads = {p.headers.get("handoff-thread-id") for p in posts}
    must(len(threads) == 1, f"{what}: the retry changed the thread ID (11.1)")


@pytest.mark.ahp(id="S-RETRY-01", section="11.1", level="MUST", interop=(7,),
                 title="After a timeout with unknown outcome the sender retries with the same key and body")
def test_retry_after_timeout(sender_ctx):
    outcome = _run(sender_ctx, Scenario(handoff="slow-first"))
    _same_transfer(sender_ctx.fault.posts("main"), "after a timeout")
    must(outcome.succeeded, f"the retried transfer did not succeed ({outcome.error})")


@pytest.mark.ahp(id="S-RETRY-02", section="11.1", level="MUST", interop=(7,),
                 title="After 503 the sender resends the same request (and SHOULD wait for Retry-After)")
def test_retry_after_header(sender_ctx, verdict):
    outcome = _run(sender_ctx, Scenario(handoff="retry-after", retry_after=1))
    posts = sender_ctx.fault.posts("main")
    _same_transfer(posts, "after 503")
    must(outcome.succeeded, f"the retried transfer did not succeed ({outcome.error})")
    waited = posts[1].at - posts[0].at
    if waited < 0.95:
        verdict.warn(f"the sender retried after {waited:.2f} s although Retry-After asked for 1 s")


@pytest.mark.ahp(id="S-RETRY-03", section="11.5", level="SHOULD",
                 title="The sender does not retry a 422 automatically")
def test_no_retry_on_422(sender_ctx, verdict):
    outcome = _run(sender_ctx, Scenario(handoff="422"))
    _refused(sender_ctx, outcome, "the receiver answered 422")
    posts = sender_ctx.fault.posts("main")
    if len(posts) != 1:
        verdict.warn(f"the sender sent {len(posts)} POSTs after a 422")


@pytest.mark.ahp(id="S-KEY-01", section="11.1", level="MUST",
                 title="Two separate transfers use two different idempotency keys")
def test_new_key_per_transfer(sender_ctx):
    sender_ctx.fault.reset(Scenario())
    first = sender_ctx.adapter.send(discovery_origin=sender_ctx.fault.origin, token=sender_ctx.token)
    second = sender_ctx.adapter.send(discovery_origin=sender_ctx.fault.origin, token=sender_ctx.token)
    must(first.succeeded and second.succeeded, "a normal transfer failed")
    keys = [p.headers.get("idempotency-key") for p in sender_ctx.fault.posts("main")]
    must(len(keys) == 2 and keys[0] != keys[1], "two logical transfers shared one idempotency key (11.1)")


@pytest.mark.ahp(id="S-OUTBOX-01", section="15", level="SHOULD", interop=(7,),
                 title="After a crash during an unknown outcome, the restarted sender resends the same bytes with the same key")
def test_restart_resends_same_bytes(sender_ctx):
    if not sender_ctx.adapter.supports_restart:
        pytest.skip("the adapter cannot simulate a sender restart")
    sender_ctx.fault.reset(Scenario(handoff="slow-first"))
    outcome = sender_ctx.adapter.crash_after_first_attempt_then_resume(
        discovery_origin=sender_ctx.fault.origin, token=sender_ctx.token)
    _same_transfer(sender_ctx.fault.posts("main"), "after the restart")
    must(outcome.succeeded, f"the resumed transfer did not succeed ({outcome.error})")
