"""Resource validation and materialization (sections 8.6, 8.7, 10 step 7, 13.5 and 13.9).

All resources of a transfer are decoded or downloaded and checked before
anything is stored; one bad resource fails the whole transfer.

Remote content is fetched like this, for every URL and every redirect hop:

1. The URL must follow the 8.6 rules and its origin must be configured for the
   sending client (checked before any network I/O, 13.9).
2. The host name is resolved and every address is checked. Loopback, private,
   link-local, cloud-metadata and other non-global addresses are refused unless
   the source is explicitly allowlisted for them.
3. The connection goes to the address that was checked (the TLS check still
   uses the host name), so DNS cannot change the answer in between.
4. Redirects are not followed automatically. Each target goes through 1 to 3.
5. Connect, read and total timeouts, a byte limit on transferred and decoded
   data, a decompression-ratio limit, and a media-type check apply.

The credential sent to the resource host is the one configured for that
origin. The sender's credential for calling this receiver is never forwarded.

Lines marked "deliberate defect" only run when a fault from faults.py is
switched on for the meta-test.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from ..wire.models import HandoffResource, InlineBlobContent, InlineTextContent, RemoteContent
from ..wire.urls import URLRuleError, check_remote_url
from .config import ReceiverConfig, ResourceSource
from .errors import Problem

# Control characters, zero-width characters, bidirectional overrides and the byte order mark.
_INVISIBLE_RANGES = ((0x00, 0x1F), (0x7F, 0x9F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2066, 0x2069), (0xFEFF, 0xFEFF))
_INVISIBLE = re.compile("[" + "".join(f"{chr(first)}-{chr(last)}" for first, last in _INVISIBLE_RANGES) + "]")
_REDIRECTS = {301, 302, 303, 307, 308}
_TEXTUAL = re.compile(r"text/.+|application/(json|xml|[a-z0-9.\-]+\+(json|xml))")
RATIO_CHECK_AFTER = 64 * 1024


def display_name(name: str) -> str:
    """Turn a resource name into a safe display name (8.6: a name is not a path).

    Directory parts and traversal components are dropped, control and
    bidirectional-override characters are removed, whitespace is collapsed.
    """
    parts = [p for p in re.split(r"[\\/]", name) if p.strip() not in ("", ".", "..")]
    last = parts[-1] if parts else ""
    cleaned = " ".join(_INVISIBLE.sub("", last).split()).strip(" .")
    return (cleaned or "resource")[:200]


@dataclass(frozen=True)
class MaterializedResource:
    position: int
    name: str
    display_name: str
    description: str | None
    blob_mime: str | None
    blob_data: bytes | None
    text_mime: str | None
    text_data: str | None

    @property
    def blob_sha256(self) -> str | None:
        return None if self.blob_data is None else hashlib.sha256(self.blob_data).hexdigest()

    @property
    def text_sha256(self) -> str | None:
        return None if self.text_data is None else hashlib.sha256(self.text_data.encode("utf-8")).hexdigest()


def _too_large(detail: str) -> Problem:
    return Problem(413, "too-large", "Content too large", detail)


def _fetch_problem(status: int, slug: str, detail: str) -> Problem:
    return Problem(status, slug, "Remote resource could not be used", detail)


def check_resource_policy(
    resources: list[HandoffResource], allowed: dict[str, ResourceSource], config: ReceiverConfig
) -> None:
    """Receiver choices beyond the wire rules, checked before any network I/O (13.9)."""
    for index, resource in enumerate(resources):
        if config.whitespace_names == "reject" and not resource.name.strip():
            raise Problem(
                422,
                "invalid-request",
                "Invalid handoff request",
                f"context.resources[{index}].name must contain a visible character "
                "(this receiver treats a whitespace-only name as empty)",
            )
        for field, rep in (("blob", resource.blob), ("text", resource.text)):
            if isinstance(rep, RemoteContent):
                origin = check_remote_url(rep.url).origin.serialize()
                if origin not in allowed and "no-origin-allowlist" not in config.faults:
                    raise Problem(
                        422,
                        "resource-origin-not-allowed",
                        "Remote resource origin not allowed",
                        f"context.resources[{index}].{field} points to an origin that is not configured "
                        "for this client.",
                    )


def is_internal_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Loopback, private, link-local (cloud metadata), shared, reserved, multicast and similar."""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return not address.is_global or address.is_multicast


def _media(value: str) -> str:
    return value.split(";", 1)[0].strip().lower()


def _charset(value: str) -> str:
    for param in value.split(";")[1:]:
        name, _, val = param.partition("=")
        if name.strip().lower() == "charset":
            return val.strip().strip('"') or "utf-8"
    return "utf-8"


class Fetcher:
    def __init__(self, config: ReceiverConfig) -> None:
        self.config = config
        context = ssl.create_default_context()
        if config.fetch_ca_file:
            context.load_verify_locations(cafile=config.fetch_ca_file)
        self._ssl = context
        self._slots = threading.BoundedSemaphore(config.fetch_concurrency)

    def _resolve(self, host: str, port: int, source: ResourceSource, where: str) -> str:
        """Resolve ``host``, refuse internal addresses, and return the address to connect to."""
        literal = host[1:-1] if host.startswith("[") else host
        addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address]
        try:
            addresses = [ipaddress.ip_address(literal)]
        except ValueError:
            try:
                infos = socket.getaddrinfo(literal, port, type=socket.SOCK_STREAM)
            except OSError:
                raise _fetch_problem(502, "resource-fetch-failed", f"{where}: the resource host could not be resolved") from None
            addresses = [ipaddress.ip_address(str(info[4][0]).split("%")[0]) for info in infos]
        if not addresses:
            raise _fetch_problem(502, "resource-fetch-failed", f"{where}: the resource host could not be resolved")
        internal_allowed = source.allow_internal or "no-internal-address-check" in self.config.faults
        if not internal_allowed and any(is_internal_address(a) for a in addresses):
            raise _fetch_problem(
                502, "resource-internal-address", f"{where}: the resource host resolves to an internal address"
            )
        first = min(addresses, key=lambda a: a.version)  # IPv4 first, so the choice does not depend on resolver order
        return f"[{first}]" if first.version == 6 else str(first)

    def _source(self, origin: str, allowed: dict[str, ResourceSource], hop: int) -> ResourceSource | None:
        source = allowed.get(origin)
        if source is not None:
            return source
        faults = self.config.faults
        if "no-origin-allowlist" in faults or ("unchecked-redirects" in faults and hop > 0):
            # deliberate defect: treat an origin that is not configured as allowed
            return ResourceSource(origin=origin, allow_internal=True, allow_http=True)
        return None

    def fetch(
        self,
        url: str,
        *,
        allowed: dict[str, ResourceSource],
        where: str,
        asserted_mime: str | None,
        textual: bool,
        max_bytes: int,
        sender_token: str | None = None,
    ) -> tuple[bytes, str]:
        """Download one representation. Returns (bytes, Content-Type of the response).

        ``sender_token`` is the bearer token of the handoff request. It is only
        ever used by the deliberate defect "forward-sender-token".
        """
        config = self.config
        deadline = time.monotonic() + config.fetch_total_timeout
        if "no-total-timeout" in config.faults:
            deadline = float("inf")  # deliberate defect: only the timeout per read is left
        timeout = httpx.Timeout(config.fetch_connect_timeout)
        current = url
        with self._slots, httpx.Client(verify=self._ssl, timeout=timeout, follow_redirects=False, trust_env=False) as client:
            for hop in range(config.fetch_max_redirects + 1):
                if time.monotonic() > deadline:
                    raise _fetch_problem(504, "resource-timeout", f"{where}: the download took too long")
                try:
                    checked = check_remote_url(current, allow_http=True)
                except URLRuleError:
                    raise _fetch_problem(502, "resource-redirect-rejected", f"{where}: a redirect target breaks the URL rules") from None
                source = self._source(checked.origin.serialize(), allowed, hop)
                if source is None or (checked.origin.scheme == "http" and not source.allow_http):
                    raise _fetch_problem(
                        502, "resource-redirect-rejected", f"{where}: a redirect points to an origin that is not allowed"
                    )
                parts = urlsplit(current)
                address = self._resolve(checked.origin.host, checked.origin.port, source, where)
                pinned = urlunsplit((parts.scheme, f"{address}:{checked.origin.port}", parts.path or "/", parts.query, ""))
                headers = {"Host": parts.netloc, "Accept": "*/*", "Accept-Encoding": "gzip, deflate, identity"}
                token = source.token
                if "forward-sender-token" in config.faults:
                    token = sender_token  # deliberate defect
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                extensions = {"sni_hostname": checked.origin.host.strip("[]")} if parts.scheme == "https" else {}
                try:
                    with client.stream("GET", pinned, headers=headers, extensions=extensions) as response:
                        if response.status_code in _REDIRECTS:
                            location = response.headers.get("location")
                            if not location:
                                raise _fetch_problem(502, "resource-fetch-failed", f"{where}: a redirect has no Location")
                            current = urljoin(current, location).split("#", 1)[0]
                            continue
                        return self._read(response, where, asserted_mime, textual, max_bytes, deadline)
                except httpx.TimeoutException:
                    raise _fetch_problem(504, "resource-timeout", f"{where}: the resource host did not answer in time") from None
                except httpx.HTTPError:
                    raise _fetch_problem(502, "resource-fetch-failed", f"{where}: the resource could not be downloaded") from None
            raise _fetch_problem(502, "resource-redirect-rejected", f"{where}: too many redirects")

    def _read(
        self,
        response: httpx.Response,
        where: str,
        asserted_mime: str | None,
        textual: bool,
        max_bytes: int,
        deadline: float,
    ) -> tuple[bytes, str]:
        if response.status_code != 200:
            raise _fetch_problem(502, "resource-fetch-failed", f"{where}: the resource host answered {response.status_code}")
        encoding = response.headers.get("content-encoding", "identity").strip().lower()
        if encoding not in ("", "identity", "gzip", "deflate"):
            raise _fetch_problem(502, "resource-fetch-failed", f"{where}: unsupported content encoding")
        declared = response.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > max_bytes:
            raise _too_large(f"{where} is larger than {max_bytes} bytes")
        media_type = response.headers.get("content-type")
        if not media_type:
            raise _fetch_problem(502, "resource-media-type-mismatch", f"{where}: the response has no Content-Type")
        if asserted_mime is not None and _media(asserted_mime) != _media(media_type):
            if "trust-asserted-media-type" not in self.config.faults:
                raise _fetch_problem(
                    502, "resource-media-type-mismatch", f"{where}: the response media type differs from the asserted one"
                )
            media_type = asserted_mime  # deliberate defect: believe the sender, not the response
        if textual and not _TEXTUAL.fullmatch(_media(media_type)):
            raise _fetch_problem(502, "resource-media-type-mismatch", f"{where}: a text representation is not textual")
        chunks: list[bytes] = []
        total = 0
        for chunk in response.iter_bytes():
            total += len(chunk)
            transferred = response.num_bytes_downloaded
            if total > max_bytes or transferred > max_bytes:
                raise _too_large(f"{where} is larger than {max_bytes} bytes")
            if total > RATIO_CHECK_AFTER and transferred and total / transferred > self.config.fetch_max_ratio:
                raise _too_large(f"{where} expands beyond the allowed decompression ratio")
            if time.monotonic() > deadline:
                raise _fetch_problem(504, "resource-timeout", f"{where}: the download took too long")
            chunks.append(chunk)
        return b"".join(chunks), media_type


def _careless_b64decode(data: str) -> bytes:
    """Deliberate defect "lenient-base64": drop invalid characters and guess the padding."""
    cleaned = "".join(c for c in data if c.isascii() and (c.isalnum() or c in "+/"))
    try:
        return base64.b64decode(cleaned + "=" * (-len(cleaned) % 4))
    except (binascii.Error, ValueError):
        return b""


def materialize(
    resources: list[HandoffResource],
    *,
    config: ReceiverConfig,
    fetcher: Fetcher | None = None,
    allowed: dict[str, ResourceSource] | None = None,
    sender_token: str | None = None,
) -> list[MaterializedResource]:
    """Decode or download every representation and enforce size limits, all or nothing.

    With ``representation_failure = "keep-valid"`` (the other reading of "required
    remote representation" in 8.6) a resource survives when one of its two
    representations fails and the other one is fine.
    """
    faults = config.faults
    unlimited = "no-size-limit" in faults  # deliberate defect
    max_per_resource = (1 << 62) if unlimited else config.max_decoded_bytes_per_resource
    max_total = (1 << 62) if unlimited else config.max_decoded_bytes_total
    out: list[MaterializedResource] = []
    total = 0

    def remote(rep: RemoteContent, where: str, textual: bool) -> tuple[bytes, str]:
        if fetcher is None or allowed is None:
            raise Problem(422, "remote-resources-unsupported", "Remote resources not supported")
        return fetcher.fetch(
            rep.url, allowed=allowed, where=where, asserted_mime=rep.mime_type, textual=textual,
            max_bytes=max_per_resource, sender_token=sender_token,
        )

    for index, resource in enumerate(resources):
        blob_data: bytes | None = None
        text_data: str | None = None
        blob_mime = text_mime = None
        failures: list[Problem] = []
        if isinstance(resource.blob, InlineBlobContent):
            blob_mime = resource.blob.mime_type
            if "lenient-base64" in faults:
                blob_data = _careless_b64decode(resource.blob.data)
            else:
                blob_data = resource.blob.decoded()
        elif isinstance(resource.blob, RemoteContent):
            try:
                blob_data, blob_mime = remote(resource.blob, f"context.resources[{index}].blob", False)
            except Problem as problem:
                failures.append(problem)
        if isinstance(resource.text, InlineTextContent):
            text_data = resource.text.data
            text_mime = resource.text.mime_type
        elif isinstance(resource.text, RemoteContent):
            try:
                raw, text_mime = remote(resource.text, f"context.resources[{index}].text", True)
                try:
                    text_data = raw.decode(_charset(text_mime))
                except (LookupError, UnicodeDecodeError):
                    raise _fetch_problem(
                        502, "resource-media-type-mismatch", f"context.resources[{index}].text is not valid text"
                    ) from None
            except Problem as problem:
                text_mime = None
                failures.append(problem)
        if failures:
            if config.representation_failure == "keep-valid" and (blob_data is not None or text_data is not None):
                pass  # keep the representation that worked
            elif "partial-resources" in faults:
                continue  # deliberate defect: silently store a partial resource set
            else:
                raise failures[0]
        size = (len(blob_data) if blob_data is not None else 0) + (
            len(text_data.encode("utf-8")) if text_data is not None else 0
        )
        if size > max_per_resource:
            raise _too_large(f"context.resources[{index}] decodes to more than {max_per_resource} bytes")
        total += size
        if total > max_total:
            raise _too_large(f"the resources decode to more than {max_total} bytes in total")
        out.append(
            MaterializedResource(
                position=index,
                name=resource.name,
                display_name=display_name(resource.name),
                description=resource.description,
                blob_mime=blob_mime,
                blob_data=blob_data,
                text_mime=text_mime,
                text_data=text_data,
            )
        )
    return out
