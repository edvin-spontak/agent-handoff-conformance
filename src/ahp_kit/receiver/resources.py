"""Resource validation and materialization (sections 8.6, 8.7, 10 step 7 and 13.5).

All resources of a transfer are decoded and checked before anything is stored;
one bad resource fails the whole transfer. Inline content is decoded here.
Remote content is not supported yet and is rejected with 422.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from ..wire.models import HandoffResource, InlineBlobContent, InlineTextContent, RemoteContent
from .errors import Problem

_INVISIBLE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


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


def check_resource_policy(resources: list[HandoffResource]) -> None:
    """Receiver choices that go beyond the wire rules. Runs before any I/O."""
    for index, resource in enumerate(resources):
        if not resource.name.strip():
            raise Problem(
                422,
                "invalid-request",
                "Invalid handoff request",
                f"context.resources[{index}].name must contain a visible character "
                "(this receiver treats a whitespace-only name as empty)",
            )
        for field, rep in (("blob", resource.blob), ("text", resource.text)):
            if isinstance(rep, RemoteContent):
                raise Problem(
                    422,
                    "remote-resources-unsupported",
                    "Remote resources not supported",
                    f"context.resources[{index}].{field} is remote; this receiver accepts inline resources only.",
                )


def materialize(
    resources: list[HandoffResource], *, max_per_resource: int, max_total: int
) -> list[MaterializedResource]:
    """Decode every representation, enforce decoded-size limits, all or nothing."""
    out: list[MaterializedResource] = []
    total = 0
    for index, resource in enumerate(resources):
        blob_data = text_data = None
        blob_mime = text_mime = None
        if isinstance(resource.blob, InlineBlobContent):
            blob_data = resource.blob.decoded()
            blob_mime = resource.blob.mime_type
        if isinstance(resource.text, InlineTextContent):
            text_data = resource.text.data
            text_mime = resource.text.mime_type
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
