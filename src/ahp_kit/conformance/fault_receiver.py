"""A receiver that misbehaves on purpose, to test senders (16.3 nos. 7 and 15).

Two local HTTPS servers: the misbehaving receiver itself and a foreign origin
that a correct sender never contacts. Each test picks a scenario; every request
is logged with its idempotency key and a digest of its body.
"""

from __future__ import annotations

import asyncio
import hashlib
import threading
import time
from dataclasses import dataclass, field

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from ..devtls import DevCA, RunningServer, reserve_port, start_https_server
from ..wire.limits import WELL_KNOWN_PATH

DISCOVERY_SCENARIOS = ("ok", "foreign-endpoint", "http-endpoint", "no-v1", "redirect-untrusted", "not-json", "status-500")
HANDOFF_SCENARIOS = (
    "ok", "javascript", "http", "userinfo", "untrusted-origin", "retry-after", "slow-first", "422", "201",
    "missing-redirect",
)


@dataclass
class Received:
    server: str
    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    at: float

    @property
    def body_sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()


@dataclass
class Scenario:
    discovery: str = "ok"
    handoff: str = "ok"
    retry_after: int = 1
    slow_seconds: float = 3.0


@dataclass
class FaultReceiver:
    origin: str
    foreign_origin: str
    servers: list[RunningServer]
    scenario: Scenario = field(default_factory=Scenario)
    log: list[Received] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def reset(self, scenario: Scenario) -> None:
        with self.lock:
            self.scenario = scenario
            self.log.clear()

    def posts(self, server: str | None = None) -> list[Received]:
        with self.lock:
            return [r for r in self.log if r.method == "POST" and (server is None or r.server == server)]

    def stop(self) -> None:
        for server in self.servers:
            server.stop()


def _apps(fault: FaultReceiver, http_origin: str) -> tuple[Starlette, Starlette]:
    async def record(request: Request, server: str) -> Received:
        body = await request.body()
        entry = Received(server, request.method, request.url.path, {k.lower(): v for k, v in request.headers.items()},
                         body, time.monotonic())
        with fault.lock:
            fault.log.append(entry)
        return entry

    async def discovery(request: Request) -> Response:
        await record(request, "main")
        mode = fault.scenario.discovery
        endpoint = fault.origin + "/handoffs"
        if mode == "foreign-endpoint":
            endpoint = fault.foreign_origin + "/handoffs"
        elif mode == "http-endpoint":
            endpoint = http_origin + "/handoffs"
        elif mode == "no-v1":
            return JSONResponse({"v2": {"handoff_endpoint_url": endpoint}})
        elif mode == "redirect-untrusted":
            return RedirectResponse(fault.foreign_origin + WELL_KNOWN_PATH, status_code=302)
        elif mode == "not-json":
            return Response(b"<html>synthetic</html>", media_type="text/html")
        elif mode == "status-500":
            return PlainTextResponse("synthetic failure", status_code=500)
        return JSONResponse({"v1": {"handoff_endpoint_url": endpoint}}, headers={"Cache-Control": "private, no-store"})

    async def handoff(request: Request) -> Response:
        entry = await record(request, "main")
        mode = fault.scenario.handoff
        attempt = len([r for r in fault.posts("main")])
        good = {"redirect_url": fault.origin + "/continue/synthetic"}
        if mode == "javascript":
            return JSONResponse({"redirect_url": "javascript:stealCredentials()"})
        if mode == "http":
            return JSONResponse({"redirect_url": http_origin + "/continue/synthetic"})
        if mode == "userinfo":
            return JSONResponse({"redirect_url": fault.origin.replace("https://", "https://user:secret@") + "/continue/x"})
        if mode == "untrusted-origin":
            return JSONResponse({"redirect_url": fault.foreign_origin + "/continue/synthetic"})
        if mode == "missing-redirect":
            return JSONResponse({"continuation": "synthetic"})
        if mode == "retry-after" and attempt == 1:
            return JSONResponse({"type": "about:blank", "status": 503}, status_code=503,
                                media_type="application/problem+json",
                                headers={"Retry-After": str(fault.scenario.retry_after)})
        if mode == "slow-first" and attempt == 1:
            await asyncio.sleep(fault.scenario.slow_seconds)
        if mode == "422":
            return JSONResponse({"type": "about:blank", "status": 422}, status_code=422, media_type="application/problem+json")
        if mode == "201":
            return JSONResponse(good, status_code=201)
        del entry
        return JSONResponse(good, headers={"Cache-Control": "no-store"})

    async def foreign(request: Request) -> Response:
        await record(request, "foreign")
        if request.method == "GET" and request.url.path == WELL_KNOWN_PATH:
            return JSONResponse({"v1": {"handoff_endpoint_url": fault.foreign_origin + "/handoffs"}})
        return JSONResponse({"redirect_url": fault.foreign_origin + "/continue/synthetic"})

    main = Starlette(routes=[Route(WELL_KNOWN_PATH, discovery), Route("/handoffs", handoff, methods=["POST"])])
    other = Starlette(routes=[Route(WELL_KNOWN_PATH, foreign), Route("/handoffs", foreign, methods=["POST"]),
                              Route("/continue/{x}", foreign)])
    return main, other


def start_fault_receiver(ca: DevCA) -> FaultReceiver:
    main_sock, foreign_sock = reserve_port(), reserve_port()
    origin = f"https://127.0.0.1:{main_sock.getsockname()[1]}"
    foreign_origin = f"https://127.0.0.1:{foreign_sock.getsockname()[1]}"
    fault = FaultReceiver(origin=origin, foreign_origin=foreign_origin, servers=[])
    main_app, foreign_app = _apps(fault, http_origin=f"http://127.0.0.1:{main_sock.getsockname()[1]}")
    cert, key = ca.issue("fault-receiver")
    fault.servers.append(start_https_server(main_app, cert_path=cert, key_path=key, sock=main_sock))
    fault.servers.append(start_https_server(foreign_app, cert_path=cert, key_path=key, sock=foreign_sock))
    return fault
