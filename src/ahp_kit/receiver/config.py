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

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..wire.headers import validate_client_id
from ..wire.limits import MAX_RESOURCES
from ..wire.urls import parse_origin


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Credential(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(min_length=1)  # a label for logs, not a secret
    token_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    user: str = Field(min_length=1)
    tenant: str = Field(min_length=1)
    client_id: str
    client_origin: str

    @field_validator("client_id")
    @classmethod
    def _client_id(cls, value: str) -> str:
        return validate_client_id(value)

    @field_validator("client_origin")
    @classmethod
    def _client_origin(cls, value: str) -> str:
        return parse_origin(value).serialize()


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

    faults: frozenset[str] = frozenset()  # deliberate defects for the meta-test, empty by default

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
        """Load a TOML file. Tokens come from environment variables named by ``token_env``."""
        with open(path, "rb") as handle:
            raw = tomllib.load(handle)
        credentials = []
        for entry in raw.pop("credentials", []):
            entry = dict(entry)
            env_name = entry.pop("token_env", None)
            if env_name is not None:
                token = os.environ.get(env_name)
                if not token:
                    raise ValueError(f"environment variable {env_name} is not set")
                entry["token_sha256"] = token_digest(token)
            credentials.append(Credential(**entry))
        return cls(credentials=tuple(credentials), **raw)
