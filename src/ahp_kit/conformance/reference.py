"""Runs the reference deployments locally over HTTPS so the suites can test them.

What starts:

* Beta, the reference receiver under test (with its sender for return transfers),
* Alpha, a second reference deployment, for the round trip (16.3 no. 11),
* the resource servers for remote resources (16.3 no. 6),
* for the sender suite: the misbehaving receiver and the reference sender.

Tokens are random per run and live only in memory. Certificates come from a
throwaway CA in a temporary directory that is deleted afterwards.
"""

from __future__ import annotations

import secrets
import tempfile
from pathlib import Path
from types import TracebackType
from typing import Any

from ..devtls import DevCA, RunningServer, reserve_port, start_https_server
from ..receiver import INSPECTION_PATH, Credential, ReceiverConfig, ResourceSource, create_app, token_digest
from ..receiver.store import Store
from ..sender import HandoffSender, Partner, SenderSettings
from .config import Capabilities, Identity, Target
from .fault_receiver import FaultReceiver, start_fault_receiver
from .plugin import SenderContext
from .resource_server import ResourceFixture, start_resource_fixture
from .roundtrip import RoundTrip
from .sender_adapter import ReferenceSenderAdapter

ALPHA_ORIGIN = "https://alpha.example"  # the client origin Alpha asserts at Beta (configured out of band)
XRAY_ORIGIN = "https://xray.example"


class ReferenceTarget:
    """Context manager: start the reference deployments and describe Beta as a Target."""

    def __init__(
        self,
        *,
        faults: frozenset[str] = frozenset(),
        sender_faults: frozenset[str] = frozenset(),
        variants: dict[str, Any] | None = None,
    ) -> None:
        self.faults = faults
        self.sender_faults = sender_faults
        self.variants = dict(variants or {})
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        self._servers: list[RunningServer] = []
        self._resources: ResourceFixture | None = None
        self._fault: FaultReceiver | None = None
        self._adapter: ReferenceSenderAdapter | None = None
        self.sender_context: SenderContext | None = None

    def __enter__(self) -> Target:
        self._tmp = tempfile.TemporaryDirectory(prefix="ahp-kit-", ignore_cleanup_errors=True)
        base = Path(self._tmp.name)
        ca = DevCA(base / "tls")
        tokens = {role: secrets.token_urlsafe(32) for role in ("user_a", "user_b", "second_client", "beta_to_alpha")}

        # Remote resources.
        resource_token = secrets.token_urlsafe(32)
        self._resources = resources = start_resource_fixture(
            ca, token=resource_token, handoff_tokens=lambda: list(tokens.values()),
            large_bytes=16 * 1024 * 1024,
        )
        assert resources.alias_origin is not None
        sources = (
            # The resource server runs on loopback, so the local test setup needs the explicit exception (8.6).
            ResourceSource(origin=resources.origin, token=resource_token, allow_internal=True),
            # The same server under a host name that resolves to loopback, without the exception.
            ResourceSource(origin=resources.alias_origin, token=resource_token, allow_internal=False),
        )
        resource_origins = tuple(s.origin for s in sources)

        # Beta: the receiver under test.
        beta_sock, alpha_sock = reserve_port(), reserve_port()
        beta_origin = f"https://127.0.0.1:{beta_sock.getsockname()[1]}"
        alpha_origin = f"https://127.0.0.1:{alpha_sock.getsockname()[1]}"
        beta_db = base / "beta.sqlite3"
        fetch_timeout = 2.0
        beta_config = ReceiverConfig(
            public_origin=beta_origin,
            database=str(beta_db),
            deployment="beta",
            inspection_endpoint=True,
            faults=self.faults,
            resource_sources=sources,
            fetch_ca_file=str(ca.ca_path),
            fetch_connect_timeout=fetch_timeout,
            fetch_total_timeout=fetch_timeout,
            max_decoded_bytes_per_resource=1024 * 1024,
            **self.variants,
            credentials=(
                Credential(id="alpha-user-a", token_sha256=token_digest(tokens["user_a"]), user="user-a",
                           tenant="tenant-1", client_id="alpha-agent", client_origin=ALPHA_ORIGIN,
                           resource_origins=resource_origins),
                Credential(id="alpha-user-b", token_sha256=token_digest(tokens["user_b"]), user="user-b",
                           tenant="tenant-1", client_id="alpha-agent", client_origin=ALPHA_ORIGIN,
                           resource_origins=resource_origins),
                Credential(id="xray-user-a", token_sha256=token_digest(tokens["second_client"]), user="user-a",
                           tenant="tenant-1", client_id="xray-agent", client_origin=XRAY_ORIGIN),
            ),
        )
        cert, key = ca.issue("beta")
        self._servers.append(start_https_server(create_app(beta_config), cert_path=cert, key_path=key, sock=beta_sock))

        # Alpha: a second reference deployment for the round trip.
        alpha_db = base / "alpha.sqlite3"
        alpha_config = ReceiverConfig(
            public_origin=alpha_origin,
            database=str(alpha_db),
            deployment="alpha",
            credentials=(
                Credential(id="beta-user-a", token_sha256=token_digest(tokens["beta_to_alpha"]), user="user-a",
                           tenant="tenant-1", client_id="beta-agent", client_origin=beta_origin),
            ),
        )
        cert, key = ca.issue("alpha")
        self._servers.append(start_https_server(create_app(alpha_config), cert_path=cert, key_path=key, sock=alpha_sock))
        verify = ca.client_context()
        alpha_sender = HandoffSender(
            SenderSettings(client_id="alpha-agent", client_origin=ALPHA_ORIGIN, verify=verify),
            {"beta": Partner(name="beta", discovery_origin=beta_origin, token=tokens["user_a"],
                             client_id="beta-agent", client_origin=beta_origin,
                             trusted_redirect_origins=(beta_origin,))},
            Store(alpha_db),
        )
        beta_sender = HandoffSender(
            SenderSettings(client_id="beta-agent", client_origin=beta_origin, verify=verify),
            {"alpha": Partner(name="alpha", discovery_origin=alpha_origin, token=tokens["beta_to_alpha"],
                              client_id="alpha-agent", client_origin=ALPHA_ORIGIN,
                              trusted_redirect_origins=(alpha_origin,))},
            Store(beta_db),
        )
        round_trip = RoundTrip(
            alpha_sender=alpha_sender, beta_sender=beta_sender,
            alpha_store=Store(alpha_db), beta_store=Store(beta_db),
            alpha_client_id="alpha-agent", alpha_client_origin=ALPHA_ORIGIN,
            beta_client_id="beta-agent", beta_client_origin=beta_origin,
        )

        # Sender suite: misbehaving receiver plus the reference sender.
        self._fault = start_fault_receiver(ca)
        self._adapter = ReferenceSenderAdapter(verify, faults=self.sender_faults)
        self.sender_context = SenderContext(self._adapter, self._fault, token="synthetic-" + secrets.token_urlsafe(16))

        name = "reference receiver"
        changes = [*sorted(self.faults), *sorted(self.sender_faults), *(f"{k}={v}" for k, v in sorted(self.variants.items()))]
        if changes:
            name += f" ({', '.join(changes)})"
        return Target(
            name=name,
            discovery_origin=beta_origin,
            user_a=Identity("user_a", "alpha-agent", ALPHA_ORIGIN, tokens["user_a"]),
            user_b=Identity("user_b", "alpha-agent", ALPHA_ORIGIN, tokens["user_b"]),
            second_client=Identity("second_client", "xray-agent", XRAY_ORIGIN, tokens["second_client"]),
            trusted_redirect_origins=(beta_origin,),
            inspection_url=beta_origin + INSPECTION_PATH,
            capabilities=Capabilities(public_discovery=False, remote_resources=True),
            # The limits Beta documents; the same number bounds inline and remote content.
            max_decoded_bytes_per_resource=beta_config.max_decoded_bytes_per_resource,
            max_remote_bytes_per_resource=beta_config.max_decoded_bytes_per_resource,
            remote_fetch_timeout=fetch_timeout,
            verify=verify,
            resources=resources,
            round_trip=round_trip,
        )

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._resources is not None:
            self._resources.stop()  # first: this ends resource responses that never finish
        for server in self._servers:
            server.stop()
        if self._fault is not None:
            self._fault.stop()
        if self._adapter is not None:
            self._adapter.close()
        if self._tmp is not None:
            self._tmp.cleanup()
