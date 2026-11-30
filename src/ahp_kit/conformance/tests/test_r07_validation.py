"""Header and body validation, error responses (sections 5.2, 8.2 to 8.7, 12)."""

from __future__ import annotations

import pytest

from ahp_kit.conformance import payloads as p
from ahp_kit.conformance.checks import require_no_side_effects, require_rejected, require_success, totals
from ahp_kit.conformance.plugin import must
from ahp_kit.conformance.probe_receiver import new_id

BAD_THREADS = {"missing": None, "space": "synthetic thread", "too-long": "t" * 256, "tab": "synthetic\tthread"}


@pytest.mark.ahp(id="R-HDR-01", section="8.2", level="MUST",
                 title="A missing or malformed Handoff-Thread-Id is rejected")
@pytest.mark.parametrize("variant", list(BAD_THREADS))
def test_bad_thread_id(probe, verdict, variant):
    before = totals(probe)
    if BAD_THREADS[variant] is None:
        exchange = probe.handoff(p.package(), omit=("Handoff-Thread-Id",))
    else:
        exchange = probe.handoff(p.package(), thread=BAD_THREADS[variant])
    require_rejected(exchange, verdict, 400, f"a thread ID that is {variant}")
    require_no_side_effects(probe, verdict, before, "the rejected request")


@pytest.mark.ahp(id="R-HDR-02", section="8.2", level="MUST",
                 title="A 255-character thread ID of visible ASCII punctuation is accepted as opaque")
def test_long_opaque_thread_id(probe):
    thread = ("!#$%&'*+-.^_`|~" * 17)[:255]
    require_success(probe.handoff(p.package(), thread=thread), probe)


BAD_KEYS = {
    "missing": None,
    "not-a-uuid": "synthetic-key-1",
    "quoted": '"2e6e1ec5-3f55-4e16-a4de-ef8d54154cce"',
    "braces": "{2e6e1ec5-3f55-4e16-a4de-ef8d54154cce}",
}


@pytest.mark.ahp(id="R-HDR-03", section="8.2", level="MUST",
                 title="A missing or malformed Idempotency-Key is rejected")
@pytest.mark.parametrize("variant", list(BAD_KEYS))
def test_bad_key(probe, verdict, variant):
    before = totals(probe)
    if BAD_KEYS[variant] is None:
        exchange = probe.handoff(p.package(), omit=("Idempotency-Key",))
    else:
        exchange = probe.handoff(p.package(), key=BAD_KEYS[variant])
    require_rejected(exchange, verdict, 400, f"an idempotency key that is {variant}")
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
    "body-is-array": lambda: [],
}


@pytest.mark.ahp(id="R-BODY-01", section="8.3", level="MUST",
                 title="A body that breaks the v1 schema is rejected and creates nothing")
@pytest.mark.parametrize("variant", list(BAD_BODIES))
def test_schema_violation(probe, verdict, variant):
    before = totals(probe)
    exchange = probe.handoff(BAD_BODIES[variant]())
    require_rejected(exchange, verdict, 422, f"a body with {variant}")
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
                 title="A body that is not JSON is answered with 400")
def test_malformed_json(probe, verdict):
    exchange = probe.handoff(raw=b'{"context": {"objective": "Synthetic", ')
    if exchange.status != 400:
        verdict.warn(f"malformed JSON got {exchange.status}; section 12 recommends 400")


@pytest.mark.ahp(id="R-BODY-04", section="12", level="RECOMMENDED",
                 title="A request that is not application/json is answered with 415")
def test_wrong_media_type(probe, verdict):
    exchange = probe.handoff(p.package(), content_type="text/plain")
    if exchange.status != 415:
        verdict.warn(f"Content-Type text/plain got {exchange.status}; section 12 recommends 415")


@pytest.mark.ahp(id="R-BODY-05", section="8.7", level="MUST",
                 title="More than 5,000 resources are rejected (413 recommended)")
def test_too_many_resources(probe, verdict):
    before = totals(probe)
    resources = [p.inline_text(f"r{i}.txt", "x") for i in range(5001)]
    exchange = probe.handoff(p.package(resources=resources))
    require_rejected(exchange, verdict, 413, "5,001 resources")
    require_no_side_effects(probe, verdict, before, "the rejected request")


OVERSIZED = {
    "inline-text": lambda: {"name": "big.txt", "text": {"type": "inline_text", "mime_type": "text/plain",
                                                        "data": "x" * 10_000_001}},
    "inline-blob": lambda: {"name": "big.bin", "blob": {"type": "inline_blob", "mime_type": "application/octet-stream",
                                                        "data": "AAAA" * 2_500_001}},
}


@pytest.mark.ahp(id="R-BODY-06", section="8.6", level="MUST",
                 title="An inline data member longer than 10,000,000 characters is rejected (413 recommended)")
@pytest.mark.parametrize("variant", list(OVERSIZED))
def test_oversized_inline_data(probe, verdict, variant):
    before = totals(probe)
    exchange = probe.handoff(p.package(resources=[OVERSIZED[variant]()]))
    require_rejected(exchange, verdict, 413, f"{variant} data above the 10,000,000-character ceiling")
    require_no_side_effects(probe, verdict, before, "the rejected request")


@pytest.mark.ahp(id="R-ERR-01", section="12", level="MUST",
                 title="Error responses do not expose tokens or transferred content")
def test_errors_do_not_leak(probe, target):
    marker = "synthetic-leak-marker-" + new_id()
    resource = {"name": marker, "description": marker,
                "blob": {"type": "inline_blob", "mime_type": "text/plain", "data": marker + "!"}}
    exchange = probe.handoff(p.package(objective=marker, resources=[resource]))
    must(exchange.status is not None and exchange.status >= 400, f"the broken request got {exchange.status}")
    text = exchange.body.decode("utf-8", errors="replace")
    must(marker not in text, "the error response repeats transferred content")
    must(all(secret not in text for secret in target.secrets()), "the error response contains a token")


@pytest.mark.ahp(id="R-ERR-02", section="12", level="SHOULD",
                 title="Error responses use application/problem+json")
def test_problem_details(probe, verdict):
    exchange = probe.handoff(p.package(), thread="synthetic thread with spaces")
    if exchange.media_type != "application/problem+json":
        verdict.warn(f"an error response used '{exchange.media_type or 'no content type'}'")
