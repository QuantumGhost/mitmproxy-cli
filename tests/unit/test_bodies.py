"""Body encoding: text, binary and everything in between."""

from __future__ import annotations

import base64
from collections.abc import Callable
import gzip

from mitmproxy import http
import pytest

from mitmproxy_cli.api.bodies import declared_charset
from mitmproxy_cli.api.bodies import decode_text
from mitmproxy_cli.api.bodies import detect_charset
from mitmproxy_cli.api.bodies import encode_body
from mitmproxy_cli.api.bodies import header_value
from mitmproxy_cli.api.bodies import is_textual
from mitmproxy_cli.api.bodies import message_content_type
from mitmproxy_cli.api.bodies import render_message_body
from mitmproxy_cli.models import BodyEncoding
from mitmproxy_cli.models import BodyFormat
from mitmproxy_cli.models import BodyWireFormat

PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4


def test_header_value() -> None:
    headers = http.Headers([(b"Content-Type", b"text/plain"), (b"X-Other", b"1")])
    assert header_value(headers, b"content-type") == "text/plain"
    assert header_value(headers, b"CONTENT-TYPE") == "text/plain"
    assert header_value(headers, b"missing") is None
    assert message_content_type(http.Response.make(headers=headers)) == "text/plain"


def test_detect_charset() -> None:
    assert detect_charset(b"") == "utf-8"
    assert detect_charset(b'{"a": "\xe4\xb8\xad\xe6\x96\x87"}') == "utf_8"
    assert detect_charset("中文".encode("gb18030") * 8) == "gb18030"
    assert detect_charset(PNG) is None


@pytest.mark.parametrize(
    ("content_type", "expected"),
    [
        ("text/plain", True),
        ("text/html; charset=utf-8", True),
        ("application/json", True),
        ("application/vnd.api+json", True),
        ("image/svg+xml", True),
        ("application/x-www-form-urlencoded", True),
        ("image/png", False),
        ("video/mp4", False),
        ("font/woff2", False),
        ("application/octet-stream", None),
        (None, None),
        ("not a content type", None),
    ],
)
def test_is_textual(content_type: str | None, expected: bool | None) -> None:
    content = b"plain text" if expected is not False else PNG
    if expected is None:
        assert is_textual(content_type, content) is True
        assert is_textual(content_type, PNG) is False
    else:
        assert is_textual(content_type, content) is expected


def test_declared_charset() -> None:
    assert declared_charset('text/html; charset="UTF-8"') == "UTF-8"
    assert declared_charset("text/plain; charset=latin-1") == "latin-1"
    assert declared_charset("text/plain; charset=not-a-charset") is None
    assert declared_charset("text/plain") is None
    assert declared_charset("garbage") is None
    assert declared_charset(None) is None


def test_decode_text_prefers_declared_charset() -> None:
    # In latin-1 the last byte is 0xE9; read as UTF-8 it would be a replacement character.
    assert decode_text("café".encode("latin-1"), "text/plain; charset=latin-1") == "café"
    # A declared charset that Python does not know falls back to detection.
    assert decode_text("café".encode(), "text/plain; charset=nope") == "café"
    # Without a declaration the detector decides.
    assert decode_text("中文".encode("gb18030") * 8, "text/plain") == "中文" * 8


def test_decode_text_falls_back_for_unknown_codec(monkeypatch: pytest.MonkeyPatch) -> None:
    def unknown_codec(sample: bytes) -> str:
        return "no-such-codec"

    monkeypatch.setattr("mitmproxy_cli.api.bodies.detect_charset", unknown_codec)
    assert decode_text(b"abc\xff", None) == "abc\ufffd"


def test_encode_body_unavailable() -> None:
    body = encode_body(None, "text/plain", BodyFormat.AUTO, 100)
    assert not body.available
    assert body.size == 0
    assert body.encoding is BodyEncoding.NONE
    assert body.value is None
    assert body.content_type == "text/plain"


def test_encode_body_auto_text() -> None:
    body = encode_body(b'{"a": 1}', "application/json", BodyFormat.AUTO, 100)
    assert body.available
    assert body.size == 8
    assert body.encoding is BodyEncoding.TEXT
    assert body.value == '{"a": 1}'
    assert not body.binary
    assert not body.truncated


def test_encode_body_auto_binary() -> None:
    body = encode_body(PNG, "image/png", BodyFormat.AUTO, 4096)
    assert body.encoding is BodyEncoding.BASE64
    assert body.binary
    assert base64.b64decode(body.value or "") == PNG


@pytest.mark.parametrize(
    ("body_format", "encoding", "decode"),
    [
        (BodyFormat.BASE64, BodyEncoding.BASE64, base64.b64decode),
        (BodyFormat.HEX, BodyEncoding.HEX, bytes.fromhex),
    ],
)
def test_encode_body_explicit_binary_formats(
    body_format: BodyFormat, encoding: BodyEncoding, decode: Callable[[str], bytes]
) -> None:
    body = encode_body(PNG, None, body_format, 4096)
    assert body.encoding is encoding
    assert body.binary
    assert decode(body.value or "") == PNG


def test_encode_body_text_format_on_binary_content() -> None:
    body = encode_body(PNG, None, BodyFormat.TEXT, 4096)
    assert body.encoding is BodyEncoding.TEXT
    assert body.binary
    assert body.value is not None
    body.value.encode("utf-8")  # valid Unicode, whatever the detector made of the bytes


def test_encode_body_none_omits_value_but_keeps_metadata() -> None:
    body = encode_body(PNG, "image/png", BodyFormat.NONE, 4096)
    assert body.available
    assert body.encoding is BodyEncoding.NONE
    assert body.value is None
    assert body.size == len(PNG)


def test_encode_body_truncates() -> None:
    body = encode_body(b"abcdefghij", "text/plain", BodyFormat.TEXT, 4)
    assert body.value == "abcd"
    assert body.size == 10
    assert body.truncated


def test_encode_body_text_never_breaks_on_invalid_bytes() -> None:
    # Undecodable bytes become U+FFFD; the result is always valid Unicode.
    body = encode_body(b"ok\xff\x80", "application/octet-stream", BodyFormat.TEXT, 100)
    assert body.value is not None
    assert body.value.encode("utf-8").decode("utf-8") == body.value


def gzipped_response(body: bytes) -> http.Response:
    """A response whose stored body is gzip-compressed, as mitmproxy would hold it."""
    response = http.Response.make(
        200, headers={"Content-Encoding": "gzip", "Content-Type": "text/plain"}
    )
    response.raw_content = gzip.compress(body)
    return response


def test_render_message_body_raw_keeps_content_encoding() -> None:
    compressed = gzip.compress(b"hello")
    response = gzipped_response(b"hello")
    wire = render_message_body(response, BodyWireFormat.RAW)
    assert wire is not None
    assert wire.data == compressed
    assert wire.content_type == "text/plain"
    assert wire.content_encoding == "gzip"


@pytest.mark.parametrize(
    ("wire_format", "expected", "content_type"),
    [
        (BodyWireFormat.DECODED, b"hello", "text/plain"),
        (BodyWireFormat.TEXT, b"hello", "text/plain; charset=utf-8"),
        (BodyWireFormat.BASE64, b"aGVsbG8=", "text/plain; charset=ascii"),
        (BodyWireFormat.HEX, b"68656c6c6f", "text/plain; charset=ascii"),
    ],
)
def test_render_message_body_decodes_content_encoding(
    wire_format: BodyWireFormat, expected: bytes, content_type: str
) -> None:
    wire = render_message_body(gzipped_response(b"hello"), wire_format)
    assert wire is not None
    assert wire.data == expected
    assert wire.content_type == content_type
    assert wire.content_encoding is None


def test_render_message_body_transcodes_text_to_utf8() -> None:
    response = http.Response.make(
        200, "café".encode("latin-1"), {"Content-Type": "text/plain; charset=latin-1"}
    )
    wire = render_message_body(response, BodyWireFormat.TEXT)
    assert wire is not None
    assert wire.data == "café".encode()


def test_render_message_body_defaults_content_type() -> None:
    wire = render_message_body(
        http.Request.make("GET", "http://example.com/"), BodyWireFormat.DECODED
    )
    assert wire is not None
    assert wire.content_type == "application/octet-stream"


def test_render_message_body_unavailable() -> None:
    response = http.Response.make()
    response.raw_content = None
    assert render_message_body(response, BodyWireFormat.DECODED) is None
