"""Header and body validation, limits and error responses (sections 5.2, 8.2 to 8.7 and 12).

Most tests here are at RECOMMENDED level: the specification states what a value
MUST look like, but not that a receiver must reject a request that breaks the
rule (see checks.py). The few explicit obligations are tested at MUST level.
"""

from __future__ import annotations

import pytest

from ahp_kit.conformance import payloads as p
from ahp_kit.conformance.checks import (
    recommend_rejected,
    require_no_side_effects,
    require_rejected,
    require_success,
    totals,
)
from ahp_kit.conformance.plugin import must
from ahp_kit.conformance.probe_receiver import new_id

BAD_THREADS = {"space": "synthetic thread", "too-long": "t" * 256, "tab": "synthetic\tthread"}


@pytest.mark.ahp(id="R-HDR-01", section="8.2, 12", level="RECOMMENDED",
                 title="A Handoff-Thread-Id that breaks the 8.2 syntax is rejected with 400")
@pytest.mark.parametrize("variant", list(BAD_THREADS))
def test_bad_thread_id(probe, verdict, variant):
    before = totals(probe)
    exchange = probe.handoff(p.package(), thread=BAD_THREADS[variant])
    if recommend_rejected(exchange, verdict, 400, f"a thread ID that is {variant}"):
        require_no_side_effects(probe, verdict, before, "the rejected request")


@pytest.mark.ahp(id="R-HDR-02", section="8.2", level="MUST",
                 title="A 255-character thread ID of visible ASCII punctuation is accepted as opaque")
def test_long_opaque_thread_id(probe):
    thread = ("!#$%&'*+-.^_`|~" * 17)[:255]
    require_success(probe.handoff(p.package(), thread=thread), probe)


BAD_KEYS = {
    "not-a-uuid": "synthetic-key-1",
    "quoted": '"2e6e1ec5-3f55-4e16-a4de-ef8d54154cce"',
    "braces": "{2e6e1ec5-3f55-4e16-a4de-ef8d54154cce}",
}


@pytest.mark.ahp(id="R-HDR-03", section="8.2, 12", level="RECOMMENDED",
                 title="An Idempotency-Key that is not a bare UUID is rejected with 400")
@pytest.mark.parametrize("variant", list(BAD_KEYS))
def test_bad_key(probe, verdict, variant):
    before = totals(probe)
    exchange = probe.handoff(p.package(), key=BAD_KEYS[variant])
    if recommend_rejected(exchange, verdict, 400, f"an idempotency key that is {variant}"):
        require_no_side_effects(probe, verdict, before, "the rejected request")


@pytest.mark.ahp(id="R-HDR-04", section="5.2", level="MUST",
                 title="A handoff without Idempotency-Key is rejected (an extension must not weaken idempotency)")
def test_missing_key(probe, verdict):
    before = totals(probe)
    exchange = probe.handoff(p.package(), omit=("Idempotency-Key",))
    require_rejected(exchange, verdict, 400, "a handoff without Idempotency-Key")
    require_no_side_effects(probe, verdict, before, "the rejected request")


MISSING_HEADERS = {
    "thread-id": "Handoff-Thread-Id",
    "client-id": "Handoff-Client-Id",
    "client-origin": "Handoff-Client-Origin",
}


@pytest.mark.ahp(id="R-HDR-05", section="8.2, 12", level="RECOMMENDED",
                 title="A handoff without a REQUIRED handoff header is rejected with 400")
@pytest.mark.parametrize("variant", list(MISSING_HEADERS))
def test_missing_header(probe, verdict, variant):
    before = totals(probe)
    exchange = probe.handoff(p.package(), omit=(MISSING_HEADERS[variant],))
    if recommend_rejected(exchange, verdict, 400, f"a handoff without {MISSING_HEADERS[variant]}"):
        require_no_side_effects(probe, verdict, before, "the rejected request")


def _missing(member):
    document = p.package()
    if member == "context":
        return {}
    del document["context"][member]
    return document


def _null(member):
    document = p.package()
    document["context"][member] = None
    return document


BAD_BODIES = {
    "missing-context": lambda: _missing("context"),
    "missing-objective": lambda: _missing("objective"),
    "missing-conversation": lambda: _missing("conversation"),
    "missing-resources": lambda: _missing("resources"),
    "null-conversation": lambda: _null("conversation"),
    "null-resources": lambda: _null("resources"),
    "whitespace-objective": lambda: p.package(objective=" \t\n "),
    "system-role": lambda: p.package(conversation=[p.text_message("system", "Synthetic system text.")]),
    "empty-resource-name": lambda: p.package(resources=[p.inline_text("", "Synthetic.")]),
    "body-is-array": list,
}


@pytest.mark.ahp(id="R-BODY-01", section="8.3, 12", level="RECOMMENDED",
                 title="A body that breaks the v1 schema (8.3 to 8.6) is rejected with 422 and creates nothing")
@pytest.mark.parametrize("variant", list(BAD_BODIES))
def test_schema_violation(probe, verdict, variant):
    before = totals(probe)
    exchange = probe.handoff(BAD_BODIES[variant]())
    if recommend_rejected(exchange, verdict, 422, f"a body with {variant}"):
        require_no_side_effects(probe, verdict, before, "the rejected request")


@pytest.mark.ahp(id="R-BODY-02", section="5.2", level="MUST",
                 title="Unknown members at every level are ignored")
def test_unknown_members(probe):
    document = p.package(conversation=[p.text_message("user", "Synthetic.")],
                         resources=[p.inline_text("notes.txt", "Synthetic.")])
    document["x-synthetic"] = 1
    document["context"]["x-synthetic"] = {"nested": True}
    document["context"]["conversation"][0]["x-synthetic"] = 1
    document["context"]["conversation"][0]["content"][0]["x-synthetic"] = 1
    document["context"]["resources"][0]["x-synthetic"] = 1
    document["context"]["resources"][0]["text"]["x-synthetic"] = 1
    require_success(probe.handoff(document), probe)


@pytest.mark.ahp(id="R-BODY-03", section="12", level="RECOMMENDED",
                 title="A body that is not JSON is rejected with 400")
def test_malformed_json(probe, verdict):
    exchange = probe.handoff(raw=b'{"context": {"objective": "Synthetic", ')
    recommend_rejected(exchange, verdict, 400, "a body that is not JSON")


@pytest.mark.ahp(id="R-BODY-04", section="12", level="RECOMMENDED",
                 title="A request that is not application/json is rejected with 415")
def test_wrong_media_type(probe, verdict):
    exchange = probe.handoff(p.package(), content_type="text/plain")
    recommend_rejected(exchange, verdict, 415, "a request with Content-Type text/plain")


@pytest.mark.ahp(id="R-BODY-05", section="8.7, 12", level="RECOMMENDED",
                 title="More than 5,000 resources (the protocol ceiling) are rejected with 413")
def test_too_many_resources(probe, verdict):
    before = totals(probe)
    resources = [p.inline_text(f"r{i}.txt", "x") for i in range(5001)]
    exchange = probe.handoff(p.package(resources=resources))
    if recommend_rejected(exchange, verdict, 413, "a transfer with 5,001 resources"):
        require_no_side_effects(probe, verdict, before, "the rejected request")


OVERSIZED = {
    "inline-text": lambda: {"name": "big.txt", "text": {"type": "inline_text", "mime_type": "text/plain",
                                                        "data": "x" * 10_000_001}},
    "inline-blob": lambda: {"name": "big.bin", "blob": {"type": "inline_blob", "mime_type": "application/octet-stream",
                                                        "data": "AAAA" * 2_500_001}},
}


@pytest.mark.ahp(id="R-BODY-06", section="8.6, 12", level="RECOMMENDED",
                 title="An inline data member above 10,000,000 characters (the protocol ceiling) is rejected with 413")
@pytest.mark.parametrize("variant", list(OVERSIZED))
def test_oversized_inline_data(probe, verdict, variant):
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[OVERSIZED[variant]()]))
    if recommend_rejected(exchange, verdict, 413, f"{variant} data above the 10,000,000-character ceiling"):
        require_no_side_effects(probe, verdict, before, "the rejected request")


@pytest.mark.ahp(id="R-BODY-07", section="8.6", level="MUST",
                 title="An inline blob that decodes to more than the receiver's documented limit is rejected")
def test_decoded_limit(probe, verdict, target):
    limit = target.max_decoded_bytes_per_resource
    if limit is None:
        pytest.skip("the target configuration declares no limits.max_decoded_bytes_per_resource")
    if (limit + 1 + 2) // 3 * 4 > 10_000_000:
        pytest.skip("the declared limit cannot be exceeded within the 10,000,000-character ceiling")
    before = totals(probe)
    resource = p.inline_blob("limit.bin", b"x" * (limit + 1))
    exchange = probe.handoff(p.package(resources=[resource]))
    require_rejected(exchange, verdict, 413, f"an inline blob of {limit + 1} decoded bytes (documented limit {limit})")
    require_no_side_effects(probe, verdict, before, "the rejected request")


@pytest.mark.ahp(id="R-ERR-01", section="12", level="MUST",
                 title="Error responses do not expose tokens or transferred content")
def test_errors_do_not_leak(probe, target):
    marker = "synthetic-leak-marker-" + new_id()
    resource = {"name": marker, "description": marker,
                "blob": {"type": "inline_blob", "mime_type": "text/plain", "data": marker + "!"}}
    exchange = probe.handoff(p.package(objective=marker, resources=[resource]))
    if exchange.status is None or exchange.status < 400:
        pytest.skip(f"the request with non-alphabet base64 was not rejected ({exchange.status}); see R-RES-03")
    text = exchange.body.decode("utf-8", errors="replace")
    must(marker not in text, "the error response repeats transferred content")
    must(all(secret not in text for secret in target.secrets()), "the error response contains a token")


@pytest.mark.ahp(id="R-ERR-02", section="12", level="SHOULD",
                 title="Error responses use application/problem+json")
def test_problem_details(probe, verdict):
    exchange = probe.handoff(p.package(), omit=("Authorization",))
    if exchange.status is None or exchange.status < 400:
        pytest.skip("the request without credentials was not rejected; see R-ID-01")
    if exchange.media_type != "application/problem+json":
        verdict.warn(f"an error response used '{exchange.media_type or 'no content type'}'")
