"""Data model rules (sections 5.2, 8.3 to 8.7) and the request fingerprint (11.3)."""

from __future__ import annotations

import copy

import pytest
from pydantic import ValidationError

from ahp_kit.wire import (
    CONTENT_BLOCK_TYPES,
    DiscoveryDocument,
    HandoffRequest,
    InlineBlobContent,
    LimitExceeded,
    UnknownTypeError,
    is_strict_base64,
)
from ahp_kit.wire.fingerprint import request_fingerprint
from support import body, inline_blob, inline_text, text_message


def validate(document):
    return HandoffRequest.model_validate(document)


def causes(exc_info) -> list[type]:
    return [type((e.get("ctx") or {}).get("error")) for e in exc_info.value.errors()]


def test_minimal_package():
    request = validate(body())
    assert request.context.conversation == [] and request.context.resources == []


def test_both_content_forms_normalize_to_a_list():
    single = validate(body(conversation=[text_message("user", "hello", single=True)]))
    array = validate(body(conversation=[text_message("user", "hello")]))
    assert single.context.conversation == array.context.conversation
    assert isinstance(single.context.conversation[0].content, list)


def test_unknown_members_are_ignored():
    document = body(conversation=[text_message("user", "x")], resources=[inline_text("a.txt", "x")])
    document["extension"] = {"anything": 1}
    document["context"]["extension"] = True
    document["context"]["conversation"][0]["extension"] = 1
    document["context"]["conversation"][0]["content"][0]["extension"] = 1
    document["context"]["resources"][0]["extension"] = 1
    document["context"]["resources"][0]["text"]["extension"] = 1
    assert validate(document)


def test_unknown_type_values_are_rejected():
    with pytest.raises(ValidationError) as info:
        validate(body(conversation=[{"role": "user", "content": [{"type": "video", "url": "x"}]}]))
    assert UnknownTypeError in causes(info)
    with pytest.raises(ValidationError) as info:
        validate(body(resources=[{"name": "a", "text": {"type": "inline_json", "mime_type": "text/plain", "data": "x"}}]))
    assert UnknownTypeError in causes(info)
    # A known type in the wrong slot is rejected as well.
    with pytest.raises(ValidationError):
        validate(body(resources=[{"name": "a", "blob": {"type": "inline_text", "mime_type": "text/plain", "data": "x"}}]))


def test_rich_mcp_blocks_parse():
    assert set(CONTENT_BLOCK_TYPES) == {"text", "image", "audio", "tool_use", "tool_result"}
    request = validate(body(conversation=[{"role": "assistant", "content": [
        {"type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png"},
        {"type": "tool_use", "id": "t1", "name": "search", "input": {"q": "x"}},
    ]}]))
    assert [b.type for b in request.context.conversation[0].content] == ["image", "tool_use"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop("context"),
        lambda d: d["context"].pop("objective"),
        lambda d: d["context"].pop("conversation"),
        lambda d: d["context"].pop("resources"),
        lambda d: d["context"].__setitem__("conversation", None),
        lambda d: d["context"].__setitem__("resources", None),
        lambda d: d["context"].__setitem__("objective", " \n\t "),
        lambda d: d["context"].__setitem__("objective", 42),
        lambda d: d["context"].__setitem__("conversation", [{"role": "system", "content": []}]),
        lambda d: d["context"].__setitem__("conversation", [{"role": "user"}]),
        lambda d: d["context"].__setitem__("conversation", [{"role": "user", "content": "plain string"}]),
        lambda d: d["context"].__setitem__("resources", [{"name": "a"}]),
        lambda d: d["context"].__setitem__("resources", [{"name": "a", "blob": None, "text": None}]),
        lambda d: d["context"].__setitem__("resources", [{"name": "", "text": {"type": "inline_text", "mime_type": "text/plain", "data": "x"}}]),
        lambda d: d["context"].__setitem__("resources", [{"name": "a", "text": {"type": "inline_text", "mime_type": "not a type", "data": "x"}}]),
        lambda d: d["context"].__setitem__("resources", [{"name": "a", "text": {"type": "remote", "url": "http://alpha.example/x"}}]),
    ],
)
def test_schema_violations(mutate):
    document = body()
    mutate(document)
    with pytest.raises(ValidationError):
        validate(document)


def test_top_level_must_be_an_object():
    for document in ([], "x", 1, None):
        with pytest.raises(ValidationError):
            validate(document)


def test_base64_strictness():
    assert is_strict_base64("RXhoaWJpdCBBCg==")  # 'Exhibit A\n' from the examples document
    assert InlineBlobContent(type="inline_blob", mime_type="text/plain", data="RXhoaWJpdCBBCg==").decoded() == b"Exhibit A\n"
    assert is_strict_base64("")
    for bad in [
        "not base64!",
        "RXhoaWJpdCBBCg",  # missing padding
        "RXhoaWJp dCBBCg==",  # whitespace
        "RXhoaWJpdCBB\nCg==",  # line break
        "data:text/plain;base64,RXhoaWJpdCBBCg==",  # data-URL prefix
        "-_-_",  # URL-safe alphabet
        "RXhoaWJpdCBBCh==",  # non-zero padding bits (non-canonical)
        "====",
    ]:
        assert not is_strict_base64(bad), bad


def test_limits_raise_limit_exceeded():
    with pytest.raises(ValidationError) as info:
        validate(body(resources=[inline_text("a", "x")] * 5001))
    assert LimitExceeded in causes(info)
    with pytest.raises(ValidationError) as info:
        validate(body(resources=[inline_text("a", "x" * 10_000_001)]))
    assert LimitExceeded in causes(info)
    assert validate(body(resources=[inline_text("a", "x")] * 5000))


def test_discovery_document():
    doc = DiscoveryDocument.model_validate({"v1": {"handoff_endpoint_url": "https://b.example/h"}, "v2": {}})
    assert doc.v1.handoff_endpoint_url == "https://b.example/h"
    assert DiscoveryDocument.model_validate({"v2": {}}).v1 is None


def _fingerprint(document, **overrides):
    values = {
        "target": {"deployment": "d", "tenant": "t", "user": "u"},
        "thread_id": "T",
        "client_id": "alpha-agent",
        "client_origin": "https://alpha.example",
    }
    values.update(overrides)
    return request_fingerprint(context=validate(document).context, **values)


def test_fingerprint_is_semantic():
    base = body(
        conversation=[text_message("user", "first"), text_message("assistant", "second")],
        resources=[inline_text("a.txt", "A"), inline_blob("b.bin", b"B")],
    )
    reference = _fingerprint(base)

    reordered_keys = {"context": dict(reversed(list(base["context"].items())))}
    single_form = copy.deepcopy(base)
    single_form["context"]["conversation"][0]["content"] = single_form["context"]["conversation"][0]["content"][0]
    with_unknown = copy.deepcopy(base)
    with_unknown["context"]["x-extension"] = 1
    explicit_null = copy.deepcopy(base)
    explicit_null["context"]["resources"][0]["description"] = None
    explicit_null["context"]["resources"][0]["blob"] = None
    resources_reordered = copy.deepcopy(base)
    resources_reordered["context"]["resources"].reverse()
    for variant in (reordered_keys, single_form, with_unknown, explicit_null, resources_reordered):
        assert _fingerprint(variant) == reference

    changed_objective = copy.deepcopy(base)
    changed_objective["context"]["objective"] += " Also check governing law."
    messages_reordered = copy.deepcopy(base)
    messages_reordered["context"]["conversation"].reverse()
    for variant in (changed_objective, messages_reordered):
        assert _fingerprint(variant) != reference
    assert _fingerprint(base, thread_id="T2") != reference
    assert _fingerprint(base, client_origin="https://xray.example") != reference
    assert _fingerprint(base, target={"deployment": "d", "tenant": "t", "user": "other"}) != reference
