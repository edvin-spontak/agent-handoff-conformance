"""What the conformance suite tests: the target receiver and the identities it may use.

A target is described in a TOML file (see examples/target.example.toml). The
file never contains tokens. It names environment variables that hold them.
"""

from __future__ import annotations

import os
import ssl
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..wire.headers import validate_client_id
from ..wire.urls import parse_origin

if TYPE_CHECKING:
    from .resource_server import ResourceFixture
    from .roundtrip import RoundTrip


SLOW_FETCH_MARGIN = 10.0  # seconds a receiver may take beyond its documented remote fetch timeout


@dataclass(frozen=True)
class Identity:
    """One sender identity: a credential plus the client ID and origin it may assert."""

    role: str  # "user_a", "user_b" or "second_client"
    client_id: str
    client_origin: str
    token: str = field(repr=False)


@dataclass(frozen=True)
class Capabilities:
    public_discovery: bool = False
    remote_resources: bool = False
    rich_blocks: frozenset[str] = frozenset()  # MCP block types beyond text the target supports


@dataclass(frozen=True)
class ResourceServers:
    """Where the kit's local resource servers listen during a run (``[resources]`` in the target file)."""

    tls_dir: Path  # directory of the kit's test CA; the receiver must trust <tls_dir>/ca.pem
    ports: dict[str, int]  # "resource", "foreign", "internal", "plain"
    token: str = field(repr=False)  # the credential the receiver presents to the resource origin
    alias_host: str | None = None
    large_bytes: int = 64 * 1024 * 1024


@dataclass(frozen=True)
class Target:
    name: str
    discovery_origin: str
    user_a: Identity
    user_b: Identity | None = None
    second_client: Identity | None = None
    expired_token: str | None = field(default=None, repr=False)
    trusted_redirect_origins: tuple[str, ...] = ()
    trusted_endpoint_origins: tuple[str, ...] = ()
    inspection_url: str | None = None
    capabilities: Capabilities = Capabilities()
    # Limits the receiver documents (8.7), if declared. Without them the tests that need a number
    # cannot decide between "above the limit" and "allowed".
    max_decoded_bytes_per_resource: int | None = None  # decoded bytes of one inline resource (8.6)
    max_remote_bytes_per_resource: int | None = None  # bytes of one remote representation (8.6)
    remote_fetch_timeout: float | None = None  # total seconds for fetching one remote representation (8.6)
    verify: ssl.SSLContext | bool = True
    timeout: float = 30.0
    resource_servers: ResourceServers | None = None  # from the target file; the runner starts them
    resources: ResourceFixture | None = None  # the running resource servers
    round_trip: RoundTrip | None = None  # a way to make the target send a task back (16.3 no. 11)

    def identity(self, role: str) -> Identity | None:
        return {"user_a": self.user_a, "user_b": self.user_b, "second_client": self.second_client}[role]

    def slow_fetch_wait(self) -> float:
        """How long the suite waits for the answer to a transfer whose remote content never finishes."""
        if self.remote_fetch_timeout is None:
            return self.timeout
        return max(self.timeout, self.remote_fetch_timeout + SLOW_FETCH_MARGIN)

    def secrets(self) -> list[str]:
        """Every token, so that reports can be checked for leaks."""
        values = [i.token for i in (self.user_a, self.user_b, self.second_client) if i is not None]
        if self.expired_token:
            values.append(self.expired_token)
        if self.resource_servers:
            values.append(self.resource_servers.token)
        return values


def _token(section: dict[str, Any], name: str) -> str:
    env_name = section.get("token_env")
    if not env_name:
        raise ValueError(f"[{name}] needs token_env, the name of an environment variable holding the token")
    token = os.environ.get(env_name)
    if not token:
        raise ValueError(f"environment variable {env_name} (for [{name}]) is not set")
    return token


def _whole_number(section: dict[str, Any], key: str) -> int | None:
    value = section.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"[limits] {key} must be a positive whole number")
    return value


def load_target(path: str | Path) -> Target:
    path = Path(path)
    with open(path, "rb") as handle:
        raw = tomllib.load(handle)
    target = raw.get("target", {})
    client = raw.get("client", {})
    user_a = Identity(
        "user_a",
        validate_client_id(client["client_id"]),
        parse_origin(client["client_origin"]).serialize(),
        _token(client, "client"),
    )
    user_b = None
    if "user_b" in raw:
        user_b = Identity("user_b", user_a.client_id, user_a.client_origin, _token(raw["user_b"], "user_b"))
    second = None
    if "second_client" in raw:
        section = raw["second_client"]
        second = Identity(
            "second_client",
            validate_client_id(section["client_id"]),
            parse_origin(section["client_origin"]).serialize(),
            _token(section, "second_client"),
        )
    expired = None
    if raw.get("expired_credential", {}).get("token_env"):
        expired = _token(raw["expired_credential"], "expired_credential")
    caps = raw.get("capabilities", {})
    verify: ssl.SSLContext | bool = True
    if target.get("ca_bundle"):
        verify = ssl.create_default_context(cafile=str(path.parent / target["ca_bundle"]))
    origin = parse_origin(target["discovery_origin"]).serialize()
    limits = raw.get("limits", {})
    fetch_timeout = limits.get("remote_fetch_timeout_seconds")
    servers = None
    if "resources" in raw:
        section = raw["resources"]
        servers = ResourceServers(
            tls_dir=path.parent / section["tls_dir"],
            ports={name: int(section[f"{name}_port"]) for name in ("resource", "foreign", "internal", "plain")},
            token=_token(section, "resources"),
            alias_host=section.get("alias_host") or None,
            large_bytes=int(section.get("large_mib", 64)) * 1024 * 1024,
        )
    return Target(
        name=target.get("name", origin),
        discovery_origin=origin,
        user_a=user_a,
        user_b=user_b,
        second_client=second,
        expired_token=expired,
        trusted_redirect_origins=tuple(
            parse_origin(o).serialize() for o in target.get("trusted_redirect_origins", [origin])
        ),
        trusted_endpoint_origins=tuple(
            parse_origin(o).serialize() for o in target.get("trusted_endpoint_origins", [])
        ),
        inspection_url=target.get("inspection_url") or None,
        capabilities=Capabilities(
            public_discovery=bool(caps.get("public_discovery", False)),
            remote_resources=bool(caps.get("remote_resources", False)),
            rich_blocks=frozenset(caps.get("rich_mcp_blocks", [])),
        ),
        max_decoded_bytes_per_resource=_whole_number(limits, "max_decoded_bytes_per_resource"),
        max_remote_bytes_per_resource=_whole_number(limits, "max_remote_bytes_per_resource"),
        remote_fetch_timeout=None if fetch_timeout is None else float(fetch_timeout),
        verify=verify,
        timeout=float(target.get("timeout_seconds", 30.0)),
        resource_servers=servers,
    )
