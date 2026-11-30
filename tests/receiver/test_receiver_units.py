"""Small units of the receiver: display names, real HTTPS."""

from __future__ import annotations

import json
import ssl

import httpx
import pytest

from ahp_kit.devtls import DevCA, start_https_server
from ahp_kit.receiver import ReceiverConfig, create_app
from ahp_kit.receiver.resources import display_name
from support import TOKENS, body, headers, make_config


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("agreement.pdf", "agreement.pdf"),
        ("../../etc/passwd", "passwd"),
        ("..\\..\\Windows\\win.ini", "win.ini"),
        ("folder/", "folder"),
        ("..", "resource"),
        ("   ", "resource"),
        (".hidden", "hidden"),
        ("evil\u202etxt.exe", "eviltxt.exe"),
        ("a\x00b\x1fc", "abc"),
        ("x" * 300, "x" * 200),
    ],
)
def test_display_name(name, expected):
    assert display_name(name) == expected


def test_config_rejects_duplicate_tokens(tmp_path):
    config = make_config(tmp_path)
    with pytest.raises(ValueError):
        ReceiverConfig(
            public_origin=config.public_origin,
            database=config.database,
            credentials=(config.credentials[0], config.credentials[0]),
        )


def test_over_real_https(tmp_path):
    """Discovery and one handoff over TLS with a throwaway CA, on a free local port."""
    ca = DevCA(tmp_path / "tls")
    cert, key = ca.issue("receiver")
    from ahp_kit.devtls import reserve_port

    sock = reserve_port()
    origin = f"https://127.0.0.1:{sock.getsockname()[1]}"
    config = make_config(tmp_path, public_origin=origin)
    server = start_https_server(create_app(config), cert_path=cert, key_path=key, sock=sock)
    try:
        with httpx.Client(verify=ca.client_context(), timeout=10) as client:
            discovery = client.get(
                origin + "/.well-known/agent-handoff-spec.json",
                headers={"Authorization": f"Bearer {TOKENS['alpha-a']}"},
            )
            endpoint = discovery.json()["v1"]["handoff_endpoint_url"]
            assert endpoint == origin + "/api/ahp/v1/handoffs"
            response = client.post(endpoint, content=json.dumps(body()).encode(), headers=headers())
            assert response.status_code == 200
            assert response.json()["redirect_url"].startswith(origin + "/continue/")
        # A client that does not trust the throwaway CA must fail the TLS handshake.
        with httpx.Client(timeout=10) as untrusting, pytest.raises(httpx.ConnectError):
            untrusting.get(origin + "/.well-known/agent-handoff-spec.json")
    finally:
        server.stop()


@pytest.mark.parametrize(
    ("address", "internal"),
    [
        ("127.0.0.1", True),
        ("10.1.2.3", True),
        ("172.16.0.1", True),
        ("192.168.1.1", True),
        ("169.254.169.254", True),  # cloud metadata
        ("100.64.0.1", True),  # shared address space
        ("0.0.0.0", True),
        ("224.0.0.1", True),
        ("::1", True),
        ("fe80::1", True),
        ("fc00::1", True),
        ("::ffff:127.0.0.1", True),
        ("8.8.8.8", False),
        ("2001:4860:4860::8888", False),
    ],
)
def test_internal_addresses(address, internal):
    import ipaddress

    from ahp_kit.receiver.resources import is_internal_address

    assert is_internal_address(ipaddress.ip_address(address)) is internal


def test_persistent_dev_ca_is_reused(tmp_path):
    """A second process must be able to load the same CA: `ahp dev-ca`, then `ahp serve --tls-dir`."""
    first = DevCA(tmp_path / "tls", persistent=True)
    ca_pem = first.ca_path.read_bytes()
    second = DevCA(tmp_path / "tls", persistent=True)
    assert second.ca_path.read_bytes() == ca_pem
    cert, key = second.issue("receiver")
    server = start_https_server(create_app(make_config(tmp_path, public_discovery=True)), cert_path=cert, key_path=key)
    try:
        context = ssl.create_default_context(cafile=str(first.ca_path))
        with httpx.Client(verify=context, timeout=10) as client:
            assert client.get(server.origin + "/.well-known/agent-handoff-spec.json").status_code == 200
    finally:
        server.stop()
    throwaway = DevCA(tmp_path / "other")
    assert not (tmp_path / "other" / "ca-key.pem").exists() and throwaway.ca_path.exists()
