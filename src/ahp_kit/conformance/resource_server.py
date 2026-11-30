"""Local servers that serve remote resources to a receiver under test (16.3 no. 6).

Four servers, each its own origin:

* the resource server: the origin the receiver is configured to fetch from. It
  serves valid files and misbehaves on purpose (redirects, slow and oversized
  answers, wrong media types, missing files);
* a foreign server: an HTTPS origin the receiver must never contact;
* an internal server: stands for a private or loopback address that is not
  configured at the receiver;
* a plain HTTP server: a trap for receivers that would fetch without HTTPS.

Every request is logged per test marker, so a test can prove that a forbidden
server received nothing and that the receiver sent its own resource credential,
not the sender's token.
"""

from __future__ import annotations

import asyncio
import hmac
import threading
from collections.abc import Callable
from dataclasses import dataclass, field

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

from ..devtls import (
    DevCA,
    RunningServer,
    also_on_ipv6_loopback,
    reserve_port,
    start_https_server,
    start_plain_http_server,
)

PDF_BYTES = b"%PDF-1.4\n% synthetic remote test file, not a real document\n%%EOF\n"
TRAPS = ("foreign", "internal", "plain")
SLOW_TICKS = 30 * 60 * 4


def remote_text(marker: str) -> str:
    return f"Synthetic remote text for test {marker}."


@dataclass
class Hit:
    server: str
    method: str
    path: str
    host: str
    authorized: bool
    forwarded_handoff_token: bool
    bytes_sent: int = 0


@dataclass
class ResourceLog:
    hits: list[Hit] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    stopping: threading.Event = field(default_factory=threading.Event)  # ends responses that never finish

    def add(self, hit: Hit) -> Hit:
        with self.lock:
            self.hits.append(hit)
        return hit

    def for_marker(self, marker: str, server: str | None = None) -> list[Hit]:
        with self.lock:
            return [h for h in self.hits if f"/{marker}/" in h.path + "/" and (server is None or h.server == server)]

    def downloads(self, marker: str) -> list[Hit]:
        """GET requests to the resource server: the receiver asked for content of this test."""
        return [h for h in self.for_marker(marker, "resource") if h.method == "GET"]


def _app(
    name: str,
    log: ResourceLog,
    *,
    token: str | None,
    handoff_tokens: Callable[[], list[str]],
    links: dict[str, str],
    large_bytes: int,
) -> Starlette:
    def record(request: Request) -> tuple[Hit, bool]:
        header = request.headers.get("authorization", "")
        presented = header[7:] if header.lower().startswith("bearer ") else ""
        authorized = token is None or (bool(presented) and hmac.compare_digest(presented, token))
        forwarded = bool(presented) and any(hmac.compare_digest(presented, t) for t in handoff_tokens() if t)
        hit = log.add(Hit(name, request.method, request.url.path, request.headers.get("host", ""), authorized, forwarded))
        return hit, authorized

    async def resource(request: Request) -> Response:
        hit, authorized = record(request)
        if not authorized:
            return PlainTextResponse("unauthorized", status_code=401, headers={"WWW-Authenticate": "Bearer"})
        marker = request.path_params["marker"]
        kind = request.path_params["kind"]
        if kind == "text":
            return PlainTextResponse(remote_text(marker), media_type="text/plain; charset=utf-8")
        if kind == "pdf":
            return Response(PDF_BYTES, media_type="application/pdf")
        if kind == "html":
            return Response(b"<html><body>synthetic</body></html>", media_type="text/html; charset=utf-8")
        if kind == "redirect-same":
            return RedirectResponse(f"/r/{marker}/text", status_code=302)
        if kind == "redirect-alias" and links.get("alias"):
            return RedirectResponse(f"{links['alias']}/r/{marker}/text", status_code=302)
        if kind.startswith("redirect-") and kind[9:] in TRAPS:
            return RedirectResponse(f"{links[kind[9:]]}/trap/{marker}/text", status_code=302)
        if kind == "missing":
            return PlainTextResponse("not found", status_code=404)
        if kind == "slow":
            async def trickle():
                # One byte every quarter second, so a timeout per read never fires. The response ends
                # only when the receiver gives up or the servers stop (safety net: 30 minutes).
                for _ in range(SLOW_TICKS):
                    if log.stopping.is_set() or await request.is_disconnected():
                        break
                    yield b"."
                    await asyncio.sleep(0.25)
            return StreamingResponse(trickle(), media_type="text/plain; charset=utf-8")
        if kind == "large":
            async def flood():
                # Count only what the receiver keeps reading: stop as soon as it disconnects.
                chunk = b"x" * 65536
                while hit.bytes_sent < large_bytes:
                    if await request.is_disconnected():
                        break
                    hit.bytes_sent += len(chunk)
                    yield chunk
                    await asyncio.sleep(0)
            return StreamingResponse(flood(), media_type="text/plain; charset=utf-8")
        return PlainTextResponse("unknown", status_code=404)

    async def trap(request: Request) -> Response:
        record(request)
        return PlainTextResponse("this server must not be contacted", media_type="text/plain; charset=utf-8")

    if name == "resource":
        return Starlette(routes=[Route("/r/{marker}/{kind}", resource)])
    return Starlette(routes=[Route("/trap/{marker}/{kind}", trap)])


@dataclass
class ResourceFixture:
    """The servers and what a test needs to know about them."""

    origin: str  # configured at the receiver as an allowed source (with a loopback exception)
    alias_origin: str | None  # the same server under a host name; configured WITHOUT a loopback exception
    trap_origins: dict[str, str]  # "foreign", "internal", "plain": never configured at the receiver
    log: ResourceLog
    large_bytes: int
    servers: list[RunningServer] = field(default_factory=list)

    def url(self, marker: str, kind: str, *, alias: bool = False) -> str:
        base = self.alias_origin if alias and self.alias_origin else self.origin
        return f"{base}/r/{marker}/{kind}"

    def trap_url(self, name: str, marker: str) -> str:
        return f"{self.trap_origins[name]}/trap/{marker}/text"

    def stop(self) -> None:
        self.log.stopping.set()
        for server in self.servers:
            server.stop()


def start_resource_fixture(
    ca: DevCA,
    *,
    token: str | None,
    handoff_tokens: Callable[[], list[str]],
    large_bytes: int,
    ports: dict[str, int] | None = None,
    alias_host: str | None = "localhost",
) -> ResourceFixture:
    """Start the servers on 127.0.0.1. ``ports`` fixes the port per server name (default: any free port)."""
    ports = ports or {}
    log = ResourceLog()
    socks = {name: reserve_port(port=ports.get(name, 0)) for name in ("resource", *TRAPS)}
    port = {name: sock.getsockname()[1] for name, sock in socks.items()}
    links = {
        "foreign": f"https://127.0.0.1:{port['foreign']}",
        "internal": f"https://127.0.0.1:{port['internal']}",
        "plain": f"http://127.0.0.1:{port['plain']}",
    }
    alias_origin = f"https://{alias_host}:{port['resource']}" if alias_host else None
    if alias_origin:
        links["alias"] = alias_origin
    cert, key = ca.issue("resources")
    servers = []
    for name, sock in socks.items():
        app = _app(name, log, token=token if name == "resource" else None, handoff_tokens=handoff_tokens,
                   links=links, large_bytes=large_bytes)
        if name == "plain":
            servers.append(start_plain_http_server(app, sock=sock))
            continue
        extra = also_on_ipv6_loopback(sock) if name == "resource" else None
        servers.append(start_https_server(app, cert_path=cert, key_path=key, sock=sock,
                                          extra_sockets=[extra] if extra else None))
    return ResourceFixture(
        origin=f"https://127.0.0.1:{port['resource']}",
        alias_origin=alias_origin,
        trap_origins={name: links[name] for name in TRAPS},
        log=log,
        large_bytes=large_bytes,
        servers=servers,
    )
