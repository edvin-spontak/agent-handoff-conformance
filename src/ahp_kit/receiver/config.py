"""Configuration of the reference receiver.

Credentials are stored as SHA-256 digests of the bearer tokens, never as the
tokens themselves. Each credential belongs to exactly one user, one tenant, one
client ID and one client origin (sections 6 and 13.2).
"""

from __future__ import annotations

import hashlib
import os
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..wire.headers import validate_client_id
from ..wire.limits import MAX_RESOURCES
from ..wire.urls import parse_origin


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise ValueError(f"environment variable {name} is not set")
    return value


class Credential(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(min_length=1)  # a label for logs, not a secret
    token_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    user: str = Field(min_length=1)
    tenant: str = Field(min_length=1)
    client_id: str
    client_origin: str
    resource_origins: tuple[str, ...] = ()  # sources this sender may reference in remote resources

    @field_validator("client_id")
    @classmethod
    def _client_id(cls, value: str) -> str:
        return validate_client_id(value)

    @field_validator("client_origin")
    @classmethod
    def _client_origin(cls, value: str) -> str:
        return parse_origin(value).serialize()

    @field_validator("resource_origins")
    @classmethod
    def _resource_origins(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(parse_origin(v, allow_http=True).serialize() for v in value)


class ResourceSource(BaseModel):
    """An origin the receiver may fetch remote resources from (8.6, 13.5)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    origin: str
    token: str | None = Field(default=None, repr=False)  # credential the receiver presents to this origin only
    allow_internal: bool = False  # explicit exception for loopback or private addresses (local development)
    allow_http: bool = False  # 8.6: only in an explicitly configured local development environment

    @field_validator("origin")
    @classmethod
    def _origin(cls, value: str) -> str:
        return parse_origin(value, allow_http=True).serialize()


class ReceiverConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    public_origin: str  # where this receiver is served, e.g. https://127.0.0.1:8443
    database: str  # path of the SQLite file
    deployment: str = "reference"  # receiver deployment identity, part of the idempotency scope
    credentials: tuple[Credential, ...] = ()
    public_discovery: bool = False
    inspection_endpoint: bool = False  # test-only counters, never enable in production

    max_request_bytes: int = 32 * 1024 * 1024
    max_messages: int = 1_000
    max_resources: int = MAX_RESOURCES
    max_decoded_bytes_per_resource: int = 8 * 1024 * 1024
    max_decoded_bytes_total: int = 24 * 1024 * 1024
    idempotency_wait_seconds: float = 30.0
    pending_lease_seconds: float = 120.0

    resource_sources: tuple[ResourceSource, ...] = ()
    fetch_ca_file: str | None = None  # extra CA for fetching, e.g. a local test CA
    fetch_connect_timeout: float = 5.0
    fetch_total_timeout: float = 10.0
    fetch_max_redirects: int = 3
    fetch_max_ratio: float = 100.0  # decoded bytes per transferred byte
    fetch_concurrency: int = 8

    faults: frozenset[str] = frozenset()  # deliberate defects for the meta-test, empty by default

    # Alternative readings where the specification allows more than one behaviour (see faults.py).
    fingerprint_mode: Literal["semantic", "canonical-json"] = "semantic"
    key_case: Literal["normalize", "strict"] = "normalize"
    origin_spelling: Literal["normalize", "strict"] = "normalize"
    representation_failure: Literal["reject", "keep-valid"] = "reject"
    whitespace_names: Literal["reject", "accept"] = "reject"
    foreign_thread: Literal["separate", "conflict"] = "separate"
    # "lenient" accepts two inputs beyond the specification, as section 2 allows: thread IDs of up
    # to 1,024 characters and inline base64 without padding.
    input_leniency: Literal["strict", "lenient"] = "strict"

    @field_validator("faults")
    @classmethod
    def _known_faults(cls, value: frozenset[str]) -> frozenset[str]:
        from .faults import RECEIVER_FAULTS

        unknown = set(value) - set(RECEIVER_FAULTS)
        if unknown:
            raise ValueError(f"unknown faults: {sorted(unknown)}")
        return value

    @field_validator("public_origin")
    @classmethod
    def _public_origin(cls, value: str) -> str:
        return parse_origin(value).serialize()

    @field_validator("max_resources")
    @classmethod
    def _max_resources(cls, value: int) -> int:
        if not 0 <= value <= MAX_RESOURCES:
            raise ValueError("must be between 0 and the protocol ceiling of 5,000")
        return value

    @model_validator(mode="after")
    def _unique_credentials(self) -> ReceiverConfig:
        ids = [c.id for c in self.credentials]
        digests = [c.token_sha256 for c in self.credentials]
        if len(set(ids)) != len(ids) or len(set(digests)) != len(digests):
            raise ValueError("credential ids and tokens must be unique")
        return self

    @classmethod
    def from_toml(cls, path: str | Path) -> ReceiverConfig:
        """Load a TOML file (see examples/receiver.example.toml).

        Tokens come from environment variables named by ``token_env``. The paths
        ``database`` and ``fetch_ca_file`` are relative to the file's directory.
        """
        path = Path(path)
        with open(path, "rb") as handle:
            raw = tomllib.load(handle)
        for key in ("database", "fetch_ca_file"):
            if raw.get(key):
                raw[key] = str(path.parent / raw[key])
        sources = []
        for item in raw.pop("resource_sources", []):
            entry = dict(item)
            env_name = entry.pop("token_env", None)
            if env_name is not None:
                entry["token"] = _env(env_name)
            sources.append(ResourceSource(**entry))
        credentials = []
        for item in raw.pop("credentials", []):
            entry = dict(item)
            env_name = entry.pop("token_env", None)
            if env_name is not None:
                entry["token_sha256"] = token_digest(_env(env_name))
            credentials.append(Credential(**entry))
        return cls(credentials=tuple(credentials), resource_sources=tuple(sources), **raw)
