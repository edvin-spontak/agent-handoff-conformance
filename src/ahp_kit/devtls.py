"""Local HTTPS for tests and demos: a throwaway certificate authority (trustme) and
a helper that runs an ASGI app with uvicorn in a background thread.

Different ports on 127.0.0.1 are different origins, so one machine can host the
sender, the receiver, a resource server and an untrusted origin side by side.

The CA is for local testing only. By default it lives in a temporary directory
and is trusted only by the clients of this kit. With ``persistent=True`` the CA
and its private key are kept in the given directory, so that another local
process can be told to trust ``ca.pem`` before a test run. Never add this CA to
a system trust store.
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import trustme
import uvicorn

LOCAL_HOSTNAMES = ("127.0.0.1", "localhost", "::1")


class DevCA:
    def __init__(self, directory: Path, *, persistent: bool = False) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        self.directory = directory
        self.ca_path = directory / "ca.pem"
        key_path = directory / "ca-key.pem"
        if persistent and self.ca_path.exists() and key_path.exists():
            self._ca = trustme.CA.from_pem(self.ca_path.read_bytes(), key_path.read_bytes())
            return
        self._ca = trustme.CA(organization_name="agent-handoff-conformance throwaway test CA")
        self._ca.cert_pem.write_to_path(str(self.ca_path))
        if persistent:
            self._ca.private_key_pem.write_to_path(str(key_path))

    def issue(self, name: str, hostnames: tuple[str, ...] = LOCAL_HOSTNAMES) -> tuple[Path, Path]:
        """Write a server certificate chain and key for ``hostnames``; return their paths."""
        cert = self._ca.issue_cert(*hostnames)
        cert_path = self.directory / f"{name}.cert.pem"
        key_path = self.directory / f"{name}.key.pem"
        for index, blob in enumerate(cert.cert_chain_pems):
            blob.write_to_path(str(cert_path), append=index > 0)
        cert.private_key_pem.write_to_path(str(key_path))
        return cert_path, key_path

    def client_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context()
        self._ca.configure_trust(context)
        return context


@dataclass
class RunningServer:
    server: uvicorn.Server
    thread: threading.Thread
    host: str
    port: int
    scheme: str = "https"

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)


def reserve_port(host: str = "127.0.0.1", port: int = 0) -> socket.socket:
    """Bind a socket on ``port`` (0: any free port). Pass it to ``start_https_server``."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((host, port))
    return sock


def also_on_ipv6_loopback(sock: socket.socket) -> socket.socket | None:
    """Bind [::1] on the same port as an IPv4 loopback socket, if the system allows it."""
    try:
        extra = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        extra.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        extra.bind(("::1", sock.getsockname()[1]))
        return extra
    except OSError:
        return None


def _start(config: uvicorn.Config, sockets: list[socket.socket], scheme: str, timeout: float) -> RunningServer:
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": sockets}, daemon=True)
    thread.start()
    deadline = time.monotonic() + timeout
    while not server.started:
        if not thread.is_alive() or time.monotonic() > deadline:
            raise RuntimeError("the local server did not start")
        time.sleep(0.01)
    host, port = sockets[0].getsockname()[:2]
    return RunningServer(server, thread, host, port, scheme)


def start_https_server(
    app: Any,
    *,
    cert_path: Path,
    key_path: Path,
    sock: socket.socket | None = None,
    extra_sockets: list[socket.socket] | None = None,
    timeout: float = 10.0,
) -> RunningServer:
    sock = sock or reserve_port()
    config = uvicorn.Config(
        app,
        ssl_certfile=str(cert_path),
        ssl_keyfile=str(key_path),
        log_level="warning",
        access_log=False,
        lifespan="off",
    )
    return _start(config, [sock, *(extra_sockets or [])], "https", timeout)


def start_plain_http_server(app: Any, *, sock: socket.socket | None = None, timeout: float = 10.0) -> RunningServer:
    """Plain HTTP, only for traps: endpoints that a conforming implementation never contacts."""
    sock = sock or reserve_port()
    config = uvicorn.Config(app, log_level="warning", access_log=False, lifespan="off")
    return _start(config, [sock], "http", timeout)
