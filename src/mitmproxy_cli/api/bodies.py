"""Turning message bodies into something JSON can carry.

Binary bodies cannot go into JSON as text, so every body is rendered in an
explicit encoding.  Whether a body is text at all, and which charset it uses
when it does not declare one, is left to charset-normalizer.
"""

from __future__ import annotations

import base64
import codecs
from dataclasses import dataclass

from charset_normalizer import from_bytes
from mitmproxy import http
from mitmproxy.net.http.headers import parse_content_type

from mitmproxy_cli.models import BodyEncoding
from mitmproxy_cli.models import BodyFormat
from mitmproxy_cli.models import BodyView
from mitmproxy_cli.models import BodyWireFormat

DETECTION_SAMPLE_BYTES = 64 * 1024
"""How much of a body charset detection looks at."""

_TEXTUAL_SUBTYPES = frozenset(
    {
        "json",
        "jsonl",
        "x-ndjson",
        "xml",
        "javascript",
        "ecmascript",
        "x-javascript",
        "typescript",
        "x-www-form-urlencoded",
        "graphql",
        "sql",
        "yaml",
        "x-yaml",
        "toml",
        "csv",
        "x-sh",
        "x-shellscript",
    }
)
_TEXTUAL_SUFFIXES = ("+json", "+xml", "+yaml", "+text")
_BINARY_MAIN_TYPES = frozenset({"image", "video", "audio", "font"})

_OCTET_STREAM = "application/octet-stream"


def header_value(headers: http.Headers, name: bytes) -> str | None:
    """First value of ``name``, or ``None``.  Header fields are bytes upstream."""
    for key, value in headers.fields:
        if key.lower() == name.lower():
            return value.decode("utf-8", "replace")
    return None


def message_content_type(message: http.Message) -> str | None:
    return header_value(message.headers, b"content-type")


def detect_charset(sample: bytes) -> str | None:
    """The charset charset-normalizer reads ``sample`` in, or ``None`` if it is binary."""
    if not sample:
        return "utf-8"
    match = from_bytes(sample).best()
    return match.encoding if match is not None else None


def declared_charset(content_type: str | None) -> str | None:
    """The charset the content type announces, if Python can decode it."""
    parsed = parse_content_type(content_type) if content_type else None
    if parsed is None:
        return None
    charset = parsed[2].get("charset", "").strip().strip("\"'")
    if not charset:
        return None
    try:
        codecs.lookup(charset)
    except LookupError:
        return None
    return charset


def is_textual(content_type: str | None, sample: bytes) -> bool:
    """Whether a body of this content type and content should be shown as text."""
    parsed = parse_content_type(content_type) if content_type else None
    if parsed is not None:
        main_type, sub_type, _ = parsed
        if (
            main_type == "text"
            or sub_type in _TEXTUAL_SUBTYPES
            or sub_type.endswith(_TEXTUAL_SUFFIXES)
        ):
            return True
        if main_type in _BINARY_MAIN_TYPES:
            return False
    return detect_charset(sample) is not None


def decode_text(content: bytes, content_type: str | None) -> str:
    """Decode with the declared charset, else the detected one, else UTF-8.

    Undecodable bytes become U+FFFD: the result must always be valid Unicode.
    """
    charset = declared_charset(content_type) or detect_charset(content) or "utf-8"
    try:
        return content.decode(charset, errors="replace")
    except LookupError:  # a charset name Python does not know; never trust detection blindly
        return content.decode("utf-8", errors="replace")


def encode_body(
    content: bytes | None,
    content_type: str | None,
    body_format: BodyFormat,
    max_bytes: int,
) -> BodyView:
    """Render ``content`` for a JSON response, cutting it off after ``max_bytes``."""
    if content is None:
        return BodyView(
            available=False,
            size=0,
            content_type=content_type,
            encoding=BodyEncoding.NONE,
            binary=False,
            truncated=False,
            value=None,
        )

    chunk = content[:max_bytes]
    truncated = len(chunk) < len(content)
    binary = not is_textual(content_type, chunk[:DETECTION_SAMPLE_BYTES])

    encoding = BodyEncoding.NONE
    value: str | None = None
    if body_format is BodyFormat.AUTO:
        encoding = BodyEncoding.BASE64 if binary else BodyEncoding.TEXT
    elif body_format is BodyFormat.TEXT:
        encoding = BodyEncoding.TEXT
    elif body_format is BodyFormat.BASE64:
        encoding = BodyEncoding.BASE64
    elif body_format is BodyFormat.HEX:
        encoding = BodyEncoding.HEX

    if encoding is BodyEncoding.TEXT:
        value = decode_text(chunk, content_type)
    elif encoding is BodyEncoding.BASE64:
        value = base64.b64encode(chunk).decode("ascii")
    elif encoding is BodyEncoding.HEX:
        value = chunk.hex()

    return BodyView(
        available=True,
        size=len(content),
        content_type=content_type,
        encoding=encoding,
        binary=binary,
        truncated=truncated,
        value=value,
    )


@dataclass(frozen=True, slots=True)
class WireBody:
    """A body rendered for the raw endpoints."""

    data: bytes
    content_type: str
    content_encoding: str | None


def render_message_body(message: http.Message, wire_format: BodyWireFormat) -> WireBody | None:
    """Render a message body as bytes; ``None`` when mitmproxy holds no body."""
    raw = message.raw_content
    if raw is None:
        return None
    content_type = message_content_type(message)
    if wire_format is BodyWireFormat.RAW:
        return WireBody(
            data=raw,
            content_type=content_type or _OCTET_STREAM,
            content_encoding=header_value(message.headers, b"content-encoding"),
        )

    content = message.get_content(strict=False)
    if content is None:  # pragma: no cover - get_content only returns None without raw_content
        return None
    if wire_format is BodyWireFormat.DECODED:
        return WireBody(
            data=content, content_type=content_type or _OCTET_STREAM, content_encoding=None
        )
    if wire_format is BodyWireFormat.TEXT:
        return WireBody(
            data=decode_text(content, content_type).encode("utf-8"),
            content_type="text/plain; charset=utf-8",
            content_encoding=None,
        )
    if wire_format is BodyWireFormat.BASE64:
        return WireBody(
            data=base64.b64encode(content),
            content_type="text/plain; charset=ascii",
            content_encoding=None,
        )
    return WireBody(
        data=content.hex().encode("ascii"),
        content_type="text/plain; charset=ascii",
        content_encoding=None,
    )
