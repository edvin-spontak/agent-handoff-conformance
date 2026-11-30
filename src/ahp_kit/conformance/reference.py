"""Runs the reference receiver locally over HTTPS so the suite can test it.

Tokens are random per run and live only in memory. Certificates come from a
throwaway CA in a temporary directory that is deleted afterwards.
"""

from __future__ import annotations

import secrets
import tempfile
from pathlib import Path
from types import TracebackType

from ..devtls import DevCA, RunningServer, reserve_port, start_https_server
from ..receiver import INSPECTION_PATH, Credential, ReceiverConfig, create_app, token_digest
from .config import Capabilities, Identity, Target

ALPHA_ORIGIN = "https://alpha.example"
XRAY_ORIGIN = "https://xray.example"


class ReferenceTarget:
    """Context manager: start the reference receiver and describe it as a Target."""

    def __init__(self, *, faults: frozenset[str] = frozenset()) -> None:
        self.faults = faults
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        self._server: RunningServer | None = None

    def __enter__(self) -> Target:
        self._tmp = tempfile.TemporaryDirectory(prefix="ahp-kit-", ignore_cleanup_errors=True)
        base = Path(self._tmp.name)
        ca = DevCA(base / "tls")
        cert, key = ca.issue("receiver")
        sock = reserve_port()
        origin = f"https://127.0.0.1:{sock.getsockname()[1]}"
        tokens = {role: secrets.token_urlsafe(32) for role in ("user_a", "user_b", "second_client")}
        config = ReceiverConfig(
            public_origin=origin,
            database=str(base / "receiver.sqlite3"),
            deployment="reference",
            inspection_endpoint=True,
            faults=self.faults,
            credentials=(
                Credential(id="alpha-user-a", token_sha256=token_digest(tokens["user_a"]), user="user-a",
                           tenant="tenant-1", client_id="alpha-agent", client_origin=ALPHA_ORIGIN),
                Credential(id="alpha-user-b", token_sha256=token_digest(tokens["user_b"]), user="user-b",
                           tenant="tenant-1", client_id="alpha-agent", client_origin=ALPHA_ORIGIN),
                Credential(id="xray-user-a", token_sha256=token_digest(tokens["second_client"]), user="user-a",
                           tenant="tenant-1", client_id="xray-agent", client_origin=XRAY_ORIGIN),
            ),
        )
        self._server = start_https_server(create_app(config), cert_path=cert, key_path=key, sock=sock)
        name = "reference receiver"
        if self.faults:
            name += f" with fault {', '.join(sorted(self.faults))}"
        return Target(
            name=name,
            discovery_origin=origin,
            user_a=Identity("user_a", "alpha-agent", ALPHA_ORIGIN, tokens["user_a"]),
            user_b=Identity("user_b", "alpha-agent", ALPHA_ORIGIN, tokens["user_b"]),
            second_client=Identity("second_client", "xray-agent", XRAY_ORIGIN, tokens["second_client"]),
            trusted_redirect_origins=(origin,),
            inspection_url=origin + INSPECTION_PATH,
            capabilities=Capabilities(public_discovery=False, remote_resources=False),
            max_request_bytes=config.max_request_bytes,
            verify=ca.client_context(),
        )

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._server is not None:
            self._server.stop()
        if self._tmp is not None:
            self._tmp.cleanup()
