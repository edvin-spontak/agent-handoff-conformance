"""Header and URL rules (sections 7.3, 8.2, 8.6, 9)."""

from __future__ import annotations

import pytest

from ahp_kit.wire import (
    HeaderError,
    Origin,
    URLRuleError,
    check_endpoint_url,
    check_redirect_url,
    check_remote_url,
    parse_client_origin,
    parse_idempotency_key,
    parse_origin,
    validate_client_id,
    validate_thread_id,
)


@pytest.mark.parametrize("value", ["a", "alpha-agent", "Alpha.Agent_1", "x" * 128])
def test_client_id_valid(value):
    assert validate_client_id(value) == value


@pytest.mark.parametrize("value", ["", "x" * 129, "alpha agent", "alpha/agent", "älpha", "alpha\n", "a:b"])
def test_client_id_invalid(value):
    with pytest.raises(HeaderError):
        validate_client_id(value)


@pytest.mark.parametrize("value", ["T", "b66d4ea0-77d9-45d7-a58f-8c04dcb95692", "!~#" * 85])
def test_thread_id_valid(value):
    assert validate_thread_id(value) == value


@pytest.mark.parametrize("value", ["", "a b", "a\tb", "x" * 256, "tab\x7f", "ümlaut", "line\n"])
def test_thread_id_invalid(value):
    with pytest.raises(HeaderError):
        validate_thread_id(value)


def test_idempotency_key_lowercased():
    upper = "2E6E1EC5-3F55-4E16-A4DE-EF8D54154CCE"
    assert parse_idempotency_key(upper) == upper.lower()
    with pytest.raises(HeaderError):
        parse_idempotency_key(upper, require_lowercase=True)


@pytest.mark.parametrize(
    "value",
    [
        '"2e6e1ec5-3f55-4e16-a4de-ef8d54154cce"',  # Structured Fields quoting (8.2 says bare)
        "{2e6e1ec5-3f55-4e16-a4de-ef8d54154cce}",
        "urn:uuid:2e6e1ec5-3f55-4e16-a4de-ef8d54154cce",
        "2e6e1ec53f554e16a4deef8d54154cce",
        "2e6e1ec5-3f55-4e16-a4de-ef8d54154cc",
        "not-a-uuid",
        "",
    ],
)
def test_idempotency_key_invalid(value):
    with pytest.raises(HeaderError):
        parse_idempotency_key(value)


def test_origin_serialization_and_normalization():
    assert parse_origin("https://alpha.example") == Origin("https", "alpha.example", 443)
    assert parse_origin("https://127.0.0.1:8443").serialize() == "https://127.0.0.1:8443"
    assert parse_origin("https://[::1]:8443").serialize() == "https://[::1]:8443"
    # Default port and uppercase host normalize to the same origin ...
    assert parse_origin("https://Alpha.EXAMPLE:443") == parse_origin("https://alpha.example")
    # ... but are not the exact RFC 6454 serialization.
    with pytest.raises(URLRuleError):
        parse_origin("https://Alpha.EXAMPLE:443", strict=True)
    with pytest.raises(URLRuleError):
        parse_origin("https://alpha.example:443", strict=True)


@pytest.mark.parametrize(
    "value",
    [
        "https://alpha.example/",
        "https://alpha.example/path",
        "https://alpha.example?x=1",
        "https://alpha.example#frag",
        "https://user@alpha.example",
        "http://alpha.example",
        "alpha.example",
        "https://",
        "https://alpha.example:0",
        "https://alpha.example:70000",
        "https://alpha..example",
        "https://-alpha.example",
        "https://0x7f.1",
        "https://1.2.3",
        "https://alpha.example ",
        "null",
    ],
)
def test_origin_invalid(value):
    with pytest.raises(URLRuleError):
        parse_origin(value)
    with pytest.raises(HeaderError):
        parse_client_origin(value)


def test_remote_url_rules():
    ok = "https://alpha.example/api/resources/01J4NW/content?sig=abc"
    assert check_remote_url(ok).origin == Origin("https", "alpha.example", 443)
    prefix = "https://alpha.example/"
    assert check_remote_url(prefix + "a" * (2083 - len(prefix)))
    with pytest.raises(URLRuleError):
        check_remote_url(prefix + "a" * (2084 - len(prefix)))
    for bad in [
        "http://alpha.example/x",
        "https://user:pw@alpha.example/x",
        "https://alpha.example/x#frag",
        "https://alpha.example\\@evil.example/x",
        "https://alpha.example/ä",
        "https://alpha.example/a b",
        "/relative/path",
        "https:alpha.example/x",
        "https://[::1/x",
    ]:
        with pytest.raises(URLRuleError):
            check_remote_url(bad)
    assert check_remote_url("http://127.0.0.1:9000/x", allow_http=True).origin.scheme == "http"


def test_endpoint_and_redirect_rules():
    assert check_endpoint_url("https://beta.example/api/ahp/v1/handoffs?tenant=1")
    with pytest.raises(URLRuleError):
        check_endpoint_url("https://beta.example/api#x")
    # A fragment is allowed in a redirect URL, user information and other schemes are not.
    assert check_redirect_url("https://beta.example/continue/1#top")
    for bad in ["javascript:stealCredentials()", "http://beta.example/c", "https://u@beta.example/c", "data:text/html,x"]:
        with pytest.raises(URLRuleError):
            check_redirect_url(bad)
