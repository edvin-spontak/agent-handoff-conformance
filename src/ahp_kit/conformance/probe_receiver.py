"""HTTP client that probes a receiver from the outside and records evidence.

Evidence keeps the method, path, status and a few headers. It never keeps
tokens: the Authorization header is always shown as redacted, and response
bodies are reduced to the problem type or the origin of a redirect URL.
"""

from __future__ import annotations

import json
import socket
import ssl
import threading
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from ..wire.limits import WELL_KNOWN_PATH
from ..wire.urls import URLRuleError, check_endpoint_url, check_redirect_url
from .config import Identity, Target

RESPONSE_HEADERS = ("content-type", "cache-control", "www-authenticate", "retry-after", "vary")
REQUEST_HEADERS = ("Handoff-Thread-Id", "Handoff-Client-Id", "Handoff-Client-Origin", "Idempotency-Key", "Content-Type")


def new_id() -> str:
    return str(uuid.uuid4())


class DiscoveryFailed(Exception):
    """The target's discovery document could not be used; handoff tests cannot run."""


class TargetUnreachable(Exception):
    """No connection to the target could be made. The test could not run; that is not a verdict."""


@dataclass
class Exchange:
    method: str
    url: str
    request_headers: dict[str, str]
    status: int | None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    error: str | None = None

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except ValueError:
            return None

    @property
    def media_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def redirect_url(self) -> str | None:
        data = self.json()
        if isinstance(data, dict) and isinstance(data.get("redirect_url"), str):
            return data["redirect_url"]
        return None

    @property
    def problem_type(self) -> str | None:
        data = self.json()
        if self.media_type == "application/problem+json" and isinstance(data, dict):
            value = data.get("type")
            return value if isinstance(value, str) else None
        return None

    def evidence(self) -> dict[str, Any]:
        item: dict[str, Any] = {"request": f"{self.method} {urlsplit(self.url).path}"}
        shown = {k: v for k, v in self.request_headers.items() if k in REQUEST_HEADERS}
        shown["Authorization"] = "Bearer <redacted>" if "Authorization" in self.request_headers else "<none>"
        item["request_headers"] = shown
        if self.error:
            item["error"] = self.error
            return item
        item["status"] = self.status
        item["response_headers"] = {k: v for k, v in self.headers.items() if k in RESPONSE_HEADERS}
        if self.problem_type:
            item["problem_type"] = self.problem_type
        if self.redirect_url:
            parts = urlsplit(self.redirect_url)
            item["redirect_url"] = f"{parts.scheme}://{parts.netloc}/..."
        return item


class Recorder:
    def __init__(self) -> None:
        self.exchanges: list[Exchange] = []
        self._lock = threading.Lock()

    def add(self, exchange: Exchange) -> Exchange:
        with self._lock:
            self.exchanges.append(exchange)
        return exchange


@dataclass
class RunState:
    """Shared by all probes of one run: the discovered endpoint and whether the target answers at all."""

    endpoint: str | None = None
    connect_failures: int = 0  # in a row; after three the run stops trying
    lock: threading.Lock = field(default_factory=threading.Lock)


class Probe:
    """Sends discovery and handoff requests to one target as one of its identities."""

    def __init__(self, target: Target, recorder: Recorder, state: RunState) -> None:
        self.target = target
        self.recorder = recorder
        self._state = state
        self._client = httpx.Client(verify=target.verify, timeout=target.timeout, follow_redirects=False)

    def close(self) -> None:
        self._client.close()

    # --- helpers ---------------------------------------------------------------------

    def identity(self, role: str) -> Identity:
        found = self.target.identity(role)
        if found is None:
            raise LookupError(role)
        return found

    def _send(
        self,
        client: httpx.Client,
        method: str,
        url: str,
        headers: dict[str, str],
        content: bytes | None,
        timeout: float | None = None,
    ) -> Exchange:
        if self._state.connect_failures >= 3:
            raise TargetUnreachable(f"no connection to {urlsplit(url).netloc} (stopped trying after three failures)")
        try:
            response = client.request(method, url, headers=headers, content=content,
                                      timeout=httpx.USE_CLIENT_DEFAULT if timeout is None else timeout)
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            with self._state.lock:
                self._state.connect_failures += 1
            self.recorder.add(Exchange(method, url, headers, None, error=type(exc).__name__))
            raise TargetUnreachable(f"{type(exc).__name__} for {urlsplit(url).netloc}") from None
        except httpx.HTTPError as exc:  # connected, but no usable HTTP response: the test decides what that means
            return self.recorder.add(Exchange(method, url, headers, None, error=type(exc).__name__))
        self._state.connect_failures = 0
        return self.recorder.add(
            Exchange(method, url, headers, response.status_code, {k.lower(): v for k, v in response.headers.items()}, response.content)
        )

    # --- discovery -------------------------------------------------------------------------

    def discover(self, role: str = "user_a", *, authenticate: bool = True) -> Exchange:
        headers = {"Accept": "application/json"}
        if authenticate:
            headers["Authorization"] = f"Bearer {self.identity(role).token}"
        return self._send(self._client, "GET", self.target.discovery_origin + WELL_KNOWN_PATH, headers, None)

    def endpoint(self) -> str:
        """The validated v1 endpoint, discovered once per run (as user A)."""
        if self._state.endpoint is not None:
            return self._state.endpoint
        exchange = self.discover("user_a", authenticate=not self.target.capabilities.public_discovery)
        data = exchange.json()
        if exchange.status != 200 or not isinstance(data, dict) or not isinstance(data.get("v1"), dict):
            raise DiscoveryFailed(f"discovery returned status {exchange.status} without a usable v1 member")
        url = data["v1"].get("handoff_endpoint_url")
        if not isinstance(url, str):
            raise DiscoveryFailed("v1.handoff_endpoint_url is missing")
        try:
            checked = check_endpoint_url(url)
        except URLRuleError as exc:
            raise DiscoveryFailed(f"v1.handoff_endpoint_url is not a valid endpoint: {exc}") from None
        allowed = (self.target.discovery_origin, *self.target.trusted_endpoint_origins)
        if checked.origin.serialize() not in allowed:
            raise DiscoveryFailed("v1.handoff_endpoint_url is on an origin that is not configured as trusted (7.3)")
        self._state.endpoint = url
        return url

    # --- handoff ---------------------------------------------------------------------------

    def handoff_headers(
        self,
        role: str = "user_a",
        *,
        thread: str | None = None,
        key: str | None = None,
        client_id: str | None = None,
        client_origin: str | None = None,
        token: str | None = None,
        content_type: str | None = "application/json",
        omit: tuple[str, ...] = (),
    ) -> dict[str, str]:
        who = self.identity(role)
        headers = {
            "Authorization": f"Bearer {token if token is not None else who.token}",
            "Accept": "application/json, application/problem+json",
            "Handoff-Thread-Id": thread if thread is not None else new_id(),
            "Handoff-Client-Id": client_id if client_id is not None else who.client_id,
            "Handoff-Client-Origin": client_origin if client_origin is not None else who.client_origin,
            "Idempotency-Key": key if key is not None else new_id(),
        }
        if content_type is not None:
            headers["Content-Type"] = content_type
        for name in omit:
            headers.pop(name, None)
        return headers

    def handoff(
        self,
        document: Any = None,
        *,
        raw: bytes | None = None,
        headers: dict[str, str] | None = None,
        client: httpx.Client | None = None,
        timeout: float | None = None,
        **header_args: Any,
    ) -> Exchange:
        """POST a handoff. ``timeout`` (seconds) replaces the target's timeout for this one request."""
        content = raw if raw is not None else json.dumps(document).encode("utf-8")
        hdrs = headers if headers is not None else self.handoff_headers(**header_args)
        return self._send(client or self._client, "POST", self.endpoint(), hdrs, content, timeout)

    def concurrent_handoffs(self, count: int, document: Any, headers: dict[str, str]) -> list[Exchange]:
        """Send ``count`` identical requests at the same moment, each on its own connection."""
        barrier = threading.Barrier(count)
        results: list[Exchange | None] = [None] * count
        errors: list[BaseException] = []
        content = json.dumps(document).encode("utf-8")
        url = self.endpoint()

        def worker(index: int) -> None:
            try:
                with httpx.Client(verify=self.target.verify, timeout=self.target.timeout) as client:
                    barrier.wait(timeout=self.target.timeout)
                    results[index] = self._send(client, "POST", url, headers, content)
            except BaseException as exc:  # reported in the calling thread below
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if errors:
            raise errors[0]
        return [r for r in results if r is not None]

    def post_and_drop(self, document: Any, headers: dict[str, str]) -> None:
        """Send a complete request, then close the connection without reading the answer.

        This creates a real unknown outcome (section 11.5): the sender cannot know
        whether the receiver committed the transfer.
        """
        url = urlsplit(self.endpoint())
        body = json.dumps(document).encode("utf-8")
        target = url.path + (f"?{url.query}" if url.query else "")
        lines = [f"POST {target} HTTP/1.1", f"Host: {url.netloc}"]
        lines += [f"{k}: {v}" for k, v in headers.items()]
        lines += [f"Content-Length: {len(body)}", "Connection: close", "", ""]
        payload = "\r\n".join(lines).encode("latin-1") + body
        context = self.target.verify if isinstance(self.target.verify, ssl.SSLContext) else ssl.create_default_context()
        host = url.hostname or ""
        port = url.port or 443
        try:
            with (
                socket.create_connection((host, port), timeout=self.target.timeout) as raw_sock,
                context.wrap_socket(raw_sock, server_hostname=host) as tls,
            ):
                tls.sendall(payload)
        except OSError as exc:
            raise TargetUnreachable(f"{type(exc).__name__} for {url.netloc}") from None
        self.recorder.add(Exchange("POST", self.endpoint(), headers, None, error="connection closed by the test before reading the response"))

    # --- optional inspection endpoint -------------------------------------------------------

    @property
    def can_inspect(self) -> bool:
        return bool(self.target.inspection_url)

    def state(self, role: str = "user_a", thread: str | None = None) -> dict[str, Any] | None:
        """Read the test-only state endpoint, if the target has one. Not recorded as evidence."""
        if not self.target.inspection_url:
            return None
        params = {"thread_id": thread} if thread is not None else {}
        response = self._client.get(
            self.target.inspection_url,
            params=params,
            headers={"Authorization": f"Bearer {self.identity(role).token}"},
        )
        response.raise_for_status()
        return response.json()


def redirect_problems(url: str | None, target: Target) -> tuple[list[str], list[str]]:
    """Check a redirect URL. Returns (MUST violations, SHOULD deviations)."""
    must: list[str] = []
    should: list[str] = []
    if url is None:
        return ["the response has no string redirect_url"], should
    try:
        checked = check_redirect_url(url)
    except URLRuleError as exc:
        return [f"redirect_url breaks section 9: {exc}"], should
    for secret in target.secrets():
        if secret and secret in url:
            must.append("redirect_url contains a bearer token")
    if checked.origin.serialize() not in target.trusted_redirect_origins:
        should.append("redirect_url is on an origin the sender has not configured (9 SHOULD)")
    return must, should
