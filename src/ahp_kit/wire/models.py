"""AHP v1 data model as Pydantic v2 models (sections 5.2, 7.3, 8.3 to 8.7, 9 and 12).

The models follow the pinned specification literally:

* unknown members are ignored (5.2),
* an unknown value of a ``type`` discriminator is rejected (5.2),
* ``content`` may be one MCP block or an array of blocks (8.5) and is
  normalized to a list,
* the resource envelope says ``mime_type`` while MCP blocks say ``mimeType`` (8.6).

Choices that belong to one receiver, such as which MCP blocks it supports,
live in the receiver package, not here.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

from .limits import MAX_INLINE_DATA_CHARS, MAX_RESOURCES
from .urls import check_remote_url


class LimitExceeded(ValueError):
    """A protocol ceiling from section 8.7 was exceeded (a receiver answers 413)."""


class UnknownTypeError(ValueError):
    """An unrecognized value of a ``type`` discriminator (section 5.2)."""


class _Model(BaseModel):
    model_config = ConfigDict(
        extra="ignore",
        strict=True,
        frozen=True,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
    )


# --- helpers ---------------------------------------------------------------------------

_TOKEN = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
_QUOTED = r'"(?:[\t \x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\t \x21-\x7e\x80-\xff])*"'
_MEDIA_TYPE_RE = re.compile(
    rf"{_TOKEN}/{_TOKEN}(?:[ \t]*;[ \t]*(?:{_TOKEN}=(?:{_TOKEN}|{_QUOTED}))?)*"
)
_BASE64_RE = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")


def check_media_type(value: str) -> str:
    """A media type in RFC 9110 syntax, for example ``text/plain; charset=utf-8``."""
    if not _MEDIA_TYPE_RE.fullmatch(value):
        raise ValueError("is not a media type such as text/plain; charset=utf-8")
    return value


def is_strict_base64(value: str) -> bool:
    """RFC 4648 section 4 base64: standard alphabet, required padding, nothing else.

    Rejects whitespace, line breaks, data-URL prefixes, the URL-safe alphabet,
    missing padding and non-canonical encodings (non-zero padding bits).
    """
    if not _BASE64_RE.fullmatch(value):
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    return base64.b64encode(raw).decode("ascii") == value


def pad_base64(value: str) -> str:
    """Add the padding that RFC 4648 requires, if it is missing."""
    return value + "=" * (-len(value) % 4)


def format_loc(loc: tuple[Any, ...]) -> str:
    """('context', 'resources', 3, 'blob') -> 'context.resources[3].blob'."""
    out = ""
    for part in loc:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            out += f".{part}" if out else str(part)
    return out


def json_pointer(loc: tuple[Any, ...]) -> str:
    """('context', 'resources', 3, 'blob') -> '/context/resources/3/blob' (RFC 6901)."""
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in loc)


def _message(error: dict[str, Any]) -> str:
    msg = str(error.get("msg", "invalid value"))
    for prefix in ("Value error, ", "Assertion failed, "):
        if msg.startswith(prefix):
            msg = msg[len(prefix) :]
    return msg


def _dispatch(value: Any, choices: dict[str, type[_Model]], what: str, context: Any = None) -> _Model:
    """Validate an object whose class is chosen by its ``type`` member."""
    if not isinstance(value, dict):
        raise ValueError(f"{what} must be a JSON object")
    type_value = value.get("type")
    if not isinstance(type_value, str):
        raise ValueError(f"{what} needs a string 'type' member")
    model = choices.get(type_value)
    if model is None:
        raise UnknownTypeError(f"{what} has a 'type' value that is not recognized here")
    try:
        return model.model_validate(value, strict=True, context=context)
    except ValidationError as exc:
        errors = exc.errors(include_url=False, include_input=False)
        first = errors[0]
        where = format_loc(first["loc"])
        text = f"{what} ({type_value}){'.' + where if where else ''}: {_message(dict(first))}"
        for error in errors:
            if isinstance((error.get("ctx") or {}).get("error"), LimitExceeded):
                raise LimitExceeded(text) from None
        raise ValueError(text) from None


# --- MCP 2025-11-25 sampling content blocks (section 8.5) ------------------------------


class Annotations(_Model):
    audience: list[Literal["user", "assistant"]] | None = None
    priority: float | None = None
    lastModified: str | None = None


class TextContent(_Model):
    type: Literal["text"]
    text: str
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class ImageContent(_Model):
    type: Literal["image"]
    data: str
    mimeType: str
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class AudioContent(_Model):
    type: Literal["audio"]
    data: str
    mimeType: str
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class ToolUseContent(_Model):
    type: Literal["tool_use"]
    id: str
    name: str
    input: dict[str, Any]
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class ToolResultContent(_Model):
    type: Literal["tool_result"]
    toolUseId: str
    content: list[dict[str, Any]]
    structuredContent: dict[str, Any] | None = None
    isError: bool | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


ContentBlock = TextContent | ImageContent | AudioContent | ToolUseContent | ToolResultContent

CONTENT_BLOCK_TYPES: dict[str, type[_Model]] = {
    "text": TextContent,
    "image": ImageContent,
    "audio": AudioContent,
    "tool_use": ToolUseContent,
    "tool_result": ToolResultContent,
}


class SamplingMessage(_Model):
    """MCP ``SamplingMessage``. ``content`` is always a list after validation."""

    role: Literal["user", "assistant"]
    content: list[ContentBlock]
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")

    @field_validator("content", mode="before")
    @classmethod
    def _content(cls, value: Any) -> Any:
        items = [value] if isinstance(value, dict) else value
        if not isinstance(items, list):
            raise ValueError("must be one content block object or an array of content blocks")
        return [
            _dispatch(block, CONTENT_BLOCK_TYPES, f"content block {index}")
            for index, block in enumerate(items)
        ]


# --- resources (section 8.6) ------------------------------------------------------------


class InlineTextContent(_Model):
    type: Literal["inline_text"]
    mime_type: str
    data: str

    @field_validator("mime_type")
    @classmethod
    def _mime(cls, value: str) -> str:
        return check_media_type(value)

    @field_validator("data")
    @classmethod
    def _data(cls, value: str) -> str:
        if len(value) > MAX_INLINE_DATA_CHARS:
            raise LimitExceeded("data is longer than 10,000,000 characters")
        return value


class InlineBlobContent(_Model):
    type: Literal["inline_blob"]
    mime_type: str
    data: str

    @field_validator("mime_type")
    @classmethod
    def _mime(cls, value: str) -> str:
        return check_media_type(value)

    @field_validator("data")
    @classmethod
    def _data(cls, value: str, info: ValidationInfo) -> str:
        if len(value) > MAX_INLINE_DATA_CHARS:
            raise LimitExceeded("data is longer than 10,000,000 characters")
        context = info.context if isinstance(info.context, dict) else {}
        if context.get("lenient_base64"):
            return value  # only for the reference receiver's deliberate defect "lenient-base64"
        if context.get("accept_unpadded_base64") and is_strict_base64(pad_base64(value)):
            return value  # a receiver extension under section 2: the padding may be left out
        if not is_strict_base64(value):
            raise ValueError(
                "data is not standard base64 (RFC 4648 section 4) with padding and "
                "without whitespace, line breaks or a data-URL prefix"
            )
        return value

    def decoded(self) -> bytes:
        return base64.b64decode(pad_base64(self.data), validate=True)


class RemoteContent(_Model):
    type: Literal["remote"]
    mime_type: str | None = None
    url: str

    @field_validator("mime_type")
    @classmethod
    def _mime(cls, value: str | None) -> str | None:
        return None if value is None else check_media_type(value)

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        return check_remote_url(value).url


class HandoffResource(_Model):
    name: str = Field(min_length=1)
    description: str | None = None
    blob: RemoteContent | InlineBlobContent | None = None
    text: RemoteContent | InlineTextContent | None = None

    @field_validator("blob", mode="before")
    @classmethod
    def _blob(cls, value: Any, info: ValidationInfo) -> Any:
        if value is None:
            return None
        return _dispatch(value, {"remote": RemoteContent, "inline_blob": InlineBlobContent}, "blob", info.context)

    @field_validator("text", mode="before")
    @classmethod
    def _text(cls, value: Any, info: ValidationInfo) -> Any:
        if value is None:
            return None
        return _dispatch(value, {"remote": RemoteContent, "inline_text": InlineTextContent}, "text", info.context)

    @model_validator(mode="after")
    def _at_least_one(self) -> HandoffResource:
        if self.blob is None and self.text is None:
            raise ValueError("at least one of blob or text must be non-null")
        return self


# --- request, response, discovery ------------------------------------------------------


class HandoffContext(_Model):
    objective: str
    conversation: list[SamplingMessage]
    resources: list[HandoffResource]

    @field_validator("objective")
    @classmethod
    def _objective(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must be non-empty after trimming surrounding whitespace")
        return value

    @field_validator("resources", mode="before")
    @classmethod
    def _resource_count(cls, value: Any) -> Any:
        if isinstance(value, list) and len(value) > MAX_RESOURCES:
            raise LimitExceeded("more than 5,000 resources")
        return value


class HandoffRequest(_Model):
    context: HandoffContext


class HandoffResponse(_Model):
    redirect_url: str


class DiscoveryV1(_Model):
    handoff_endpoint_url: str


class DiscoveryDocument(_Model):
    """7.3. Other version members (for example ``v2``) are ignored."""

    v1: DiscoveryV1 | None = None


class ProblemDetails(BaseModel):
    """RFC 9457 problem details. Extension members are kept."""

    model_config = ConfigDict(extra="allow")

    type: str = "about:blank"
    title: str | None = None
    status: int | None = None
    detail: str | None = None
    instance: str | None = None
