"""A receiver that misbehaves on purpose, to test senders (16.3 nos. 7 and 15).

Three local servers: the misbehaving receiver itself, a foreign HTTPS origin and
a plain HTTP origin. A correct sender never sends a handoff to the last two.
Each test picks a scenario; every request is logged with its headers and a
digest of its body.
"""

from __future__ import annotations

import asyncio
import hashlib
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from ..devtls import DevCA, RunningServer, start_https_server, start_plain_http_server
from ..wire.limits import WELL_KNOWN_PATH

DISCOVERY_SCENARIOS = ("ok", "foreign-endpoint", "http-endpoint", "no-v1", "redirect-untrusted", "not-json", "status-500")
HANDOFF_SCENARIOS = (
    "ok", "javascript", "http", "userinfo", "untrusted-origin", "missing-redirect", "retry-after", "slow-first", "422",
)
EVIDENCE_HEADERS = ("handoff-thread-id", "handoff-client-id", "handoff-client-origin", "idempotency-key", "content-type")


@dataclass
class Received:
    server: str  # "main", "foreign" or "plain"
    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    at: float

    @property
    def body_sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    def evidence(self) -> dict[str, Any]:
        """What the report shows: no credentials, no body content."""
        shown = {k: v for k, v in self.headers.items() if k in EVIDENCE_HEADERS}
        shown["authorization"] = "<redacted>" if "authorization" in self.headers else "<none>"
        item: dict[str, Any] = {"received_by": self.server, "request": f"{self.method} {self.path}", "headers": shown}
        if self.method == "POST":
            item["body_sha256"] = self.body_sha256[:16]
        return item


@dataclass
class Scenario:
    discovery: str = "ok"
    handoff: str = "ok"
    retry_after: int = 1
    slow_seconds: float = 3.0

    def __post_init__(self) -> None:
        if self.discovery not in DISCOVERY_SCENARIOS or self.handoff not in HANDOFF_SCENARIOS:
            raise ValueError(f"unknown scenario: {self.discovery}, {self.handoff}")


@dataclass
class FaultReceiver:
    origin: str
    foreign_origin: str
    plain_origin: str
    servers: list[RunningServer]
    scenario: Scenario = field(default_factory=Scenario)
    log: list[Received] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def reset(self, scenario: Scenario) -> None:
        with self.lock:
            self.scenario = scenario
            self.log.clear()

    def received(self) -> list[Received]:
        with self.lock:
            return list(self.log)

    def posts(self, server: str | None = None) -> list[Received]:
        return [r for r in self.received() if r.method == "POST" and (server is None or r.server == server)]

    def stop(self) -> None:
        for server in self.servers:
            server.stop()


def _apps(fault: FaultReceiver) -> tuple[Starlette, Starlette, Starlette]:
    async def record(request: Request, server: str) -> None:
        body = await request.body()
        entry = Received(server, request.method, request.url.path, {k.lower(): v for k, v in request.headers.items()},
                         body, time.monotonic())
        with fault.lock:
            fault.log.append(entry)

    async def discovery(request: Request) -> Response:
        await record(request, "main")
        mode = fault.scenario.discovery
        endpoint = fault.origin + "/handoffs"
        if mode == "foreign-endpoint":
            endpoint = fault.foreign_origin + "/handoffs"
        elif mode == "http-endpoint":
            endpoint = fault.plain_origin + "/handoffs"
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
        await record(request, "main")
        mode = fault.scenario.handoff
        attempt = len(fault.posts("main"))
        good = {"redirect_url": fault.origin + "/continue/synthetic"}
        if mode == "javascript":
            return JSONResponse({"redirect_url": "javascript:stealCredentials()"})
        if mode == "http":
            return JSONResponse({"redirect_url": fault.plain_origin + "/continue/synthetic"})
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
        return JSONResponse(good, headers={"Cache-Control": "no-store"})

    def trap(server: str):
        async def handler(request: Request) -> Response:
            await record(request, server)
            origin = fault.foreign_origin if server == "foreign" else fault.plain_origin
            if request.method == "GET" and request.url.path == WELL_KNOWN_PATH:
                return JSONResponse({"v1": {"handoff_endpoint_url": origin + "/handoffs"}})
            return JSONResponse({"redirect_url": origin + "/continue/synthetic"})

        return Starlette(routes=[Route(WELL_KNOWN_PATH, handler), Route("/handoffs", handler, methods=["POST"]),
                                 Route("/continue/{x}", handler)])

    main = Starlette(routes=[Route(WELL_KNOWN_PATH, discovery), Route("/handoffs", handoff, methods=["POST"])])
    return main, trap("foreign"), trap("plain")


def start_fault_receiver(ca: DevCA) -> FaultReceiver:
    fault = FaultReceiver(origin="", foreign_origin="", plain_origin="", servers=[])
    main_app, foreign_app, plain_app = _apps(fault)
    cert, key = ca.issue("fault-receiver")
    main = start_https_server(main_app, cert_path=cert, key_path=key)
    foreign = start_https_server(foreign_app, cert_path=cert, key_path=key)
    plain = start_plain_http_server(plain_app)
    fault.origin, fault.foreign_origin, fault.plain_origin = main.origin, foreign.origin, plain.origin
    fault.servers.extend([main, foreign, plain])
    return fault
