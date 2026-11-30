"""Local HTTPS servers that serve remote resources to a receiver under test (16.3 no. 6).

Three servers, each its own origin:

* the resource server: the origin the receiver is configured to fetch from. It
  serves valid files and misbehaves on purpose (redirects, slow and oversized
  answers, wrong media types, missing files);
* a foreign server: an origin the receiver must never contact;
* an internal server: stands for a private or loopback address.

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
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

from ..devtls import DevCA, RunningServer, also_on_ipv6_loopback, reserve_port, start_https_server

PDF_BYTES = b"%PDF-1.4\n% synthetic remote test file, not a real document\n%%EOF\n"


def remote_text(marker: str) -> str:
    return f"Synthetic remote text for test {marker}."


@dataclass
class Hit:
    server: str
    path: str
    host: str
    authorized: bool
    forwarded_handoff_token: bool
    bytes_sent: int = 0


@dataclass
class ResourceLog:
    hits: list[Hit] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def add(self, hit: Hit) -> Hit:
        with self.lock:
            self.hits.append(hit)
        return hit

    def for_marker(self, marker: str, server: str | None = None) -> list[Hit]:
        with self.lock:
            return [h for h in self.hits if f"/{marker}/" in h.path + "/" and (server is None or h.server == server)]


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
        hit = log.add(Hit(name, request.url.path, request.headers.get("host", ""), authorized, forwarded))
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
        if kind == "redirect-foreign":
            return RedirectResponse(f"{links['foreign']}/f/{marker}/text", status_code=302)
        if kind == "redirect-internal":
            return RedirectResponse(f"{links['internal']}/i/{marker}/text", status_code=302)
        if kind == "missing":
            return PlainTextResponse("not found", status_code=404)
        if kind == "slow":
            async def trickle():
                for _ in range(240):  # at most about one minute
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

    async def other(request: Request) -> Response:
        record(request)
        return PlainTextResponse("this server must not be contacted", media_type="text/plain; charset=utf-8")

    routes = [Route("/r/{marker}/{kind}", resource)] if name == "resource" else [Route("/{prefix}/{marker}/{kind}", other)]
    return Starlette(routes=routes)


@dataclass
class ResourceFixture:
    """The three servers and what a test needs to know about them."""

    origin: str  # configured at the receiver as an allowed source
    foreign_origin: str  # never configured
    internal_origin: str  # a loopback address, never configured
    alias_origin: str | None  # configured, but resolves to an internal address without an exception
    log: ResourceLog
    large_bytes: int
    servers: list[RunningServer] = field(default_factory=list)

    def url(self, marker: str, kind: str, *, alias: bool = False) -> str:
        base = self.alias_origin if alias and self.alias_origin else self.origin
        return f"{base}/r/{marker}/{kind}"

    def stop(self) -> None:
        for server in self.servers:
            server.stop()


def start_resource_fixture(
    ca: DevCA,
    *,
    token: str | None,
    handoff_tokens: Callable[[], list[str]],
    large_bytes: int,
    directory: Path,
) -> ResourceFixture:
    log = ResourceLog()
    socks = {name: reserve_port() for name in ("resource", "foreign", "internal")}
    origins = {name: f"https://127.0.0.1:{s.getsockname()[1]}" for name, s in socks.items()}
    links = {"foreign": origins["foreign"], "internal": origins["internal"]}
    cert, key = ca.issue("resources")
    servers = []
    for name, sock in socks.items():
        extra = also_on_ipv6_loopback(sock) if name == "resource" else None
        app = _app(name, log, token=token if name == "resource" else None, handoff_tokens=handoff_tokens,
                   links=links, large_bytes=large_bytes)
        servers.append(start_https_server(app, cert_path=cert, key_path=key, sock=sock,
                                          extra_sockets=[extra] if extra else None))
    resource_port = socks["resource"].getsockname()[1]
    return ResourceFixture(
        origin=origins["resource"],
        foreign_origin=origins["foreign"],
        internal_origin=origins["internal"],
        alias_origin=f"https://localhost:{resource_port}",
        log=log,
        large_bytes=large_bytes,
        servers=servers,
    )
