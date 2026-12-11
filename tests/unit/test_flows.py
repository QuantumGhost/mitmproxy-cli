"""Serialising mitmproxy flows into API models."""

from __future__ import annotations

import base64
import json

from mitmproxy import dns
from mitmproxy import http
from mitmproxy.net.dns import classes as dns_classes
from mitmproxy.net.dns import https_records
from mitmproxy.test import tflow
from mitmproxy.test import tutils

from mitmproxy_cli.api.flows import clean
from mitmproxy_cli.api.flows import detail
from mitmproxy_cli.api.flows import format_address
from mitmproxy_cli.api.flows import summarize
from mitmproxy_cli.models import BodyEncoding
from mitmproxy_cli.models import BodyFormat
from mitmproxy_cli.models import ErrorView
from mitmproxy_cli.models import HeaderField

PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4


def test_clean() -> None:
    assert clean("plain") == "plain"
    assert clean("café") == "café"
    assert clean("a\udcffb") == "a\ufffdb"  # surrogateescape, as mitmproxy decodes bytes
    assert clean("a\ud800b") == "a?b"  # a lone surrogate outside that range


def test_format_address() -> None:
    assert format_address(None) is None
    assert format_address(("127.0.0.1", 8080)) == "127.0.0.1:8080"
    assert format_address(("::1", 443)) == "[::1]:443"
    assert format_address(("host", 0)) == "host:0"
    # IPv6 sockets hand out 4-tuples (host, port, flowinfo, scope_id) at runtime,
    # even though connection.Address is typed as a 2-tuple.
    assert format_address(("::1", 443, 0, 0)) == "[::1]:443"  # pyrefly: ignore[bad-argument-type]
    assert (
        format_address(("fe80::1", 8443, 0, 3)) == "[fe80::1]:8443"  # pyrefly: ignore[bad-argument-type]
    )


def test_summarize_http_flow() -> None:
    summary = summarize(tflow.tflow(resp=True))
    assert summary.type == "http"
    assert summary.timestamp_created == 946681200
    assert summary.timestamp_start == 946681200
    assert summary.timestamp_end == 946681203
    assert summary.duration_ms == 3000.0
    assert summary.client == "127.0.0.1:22"
    assert summary.server == "address:22"
    assert summary.tls
    assert summary.request is not None
    assert summary.request.method == "GET"
    assert summary.request.url == "http://address:22/path"
    assert summary.request.http_version == "HTTP/1.1"
    assert summary.request.host == "address"
    assert summary.request.port == 22
    assert summary.request.path == "/path"
    assert summary.request.body_size == 7
    assert summary.response is not None
    assert summary.response.status_code == 200
    assert summary.response.reason == "OK"
    assert summary.response.body_size == 7
    assert summary.error is None
    assert summary.marked is None
    assert summary.comment == ""
    assert not summary.intercepted
    assert summary.live
    assert summary.is_replay is None
    assert summary.messages is None


def test_summarize_incomplete_and_annotated_flow() -> None:
    f = tflow.tflow()
    f.marked = ":grapes:"
    f.comment = "look here"
    f.is_replay = "request"
    f.intercepted = True
    f.server_conn.address = None
    summary = summarize(f)
    assert summary.response is None
    assert summary.timestamp_end is None
    assert summary.duration_ms is None
    assert summary.marked == ":grapes:"
    assert summary.comment == "look here"
    assert summary.is_replay == "request"
    assert summary.intercepted
    assert summary.server == "192.168.0.1:22"  # falls back to the resolved peer


def test_summarize_counts_messages() -> None:
    assert summarize(tflow.tflow(resp=True, ws=True)).messages == 3
    assert summarize(tflow.ttcpflow()).messages == 2
    assert summarize(tflow.tudpflow()).messages == 2
    assert summarize(tflow.tdnsflow(resp=True)).messages is None


def test_summarize_streamed_bodies_have_no_size() -> None:
    f = tflow.tflow(resp=True)
    assert f.response is not None
    f.request.raw_content = None
    f.response.raw_content = None
    summary = summarize(f)
    assert summary.request is not None
    assert summary.request.body_size is None
    assert summary.response is not None
    assert summary.response.body_size is None


def test_summarize_error() -> None:
    assert summarize(tflow.tflow(resp=True, err=True)).error == "error"


def test_detail_http_flow() -> None:
    d = detail(tflow.tflow(resp=True), BodyFormat.AUTO, 1024, 200)
    assert d.type == "http"
    assert d.duration_ms == 3000.0
    assert d.request is not None
    assert d.request.headers == [
        HeaderField(name="header", value="qvalue"),
        HeaderField(name="content-length", value="7"),
    ]
    assert d.request.trailers == []
    assert d.request.body.available
    assert d.request.body.size == 7
    assert d.request.body.encoding is BodyEncoding.TEXT
    assert d.request.body.value == "content"
    assert d.request.timestamp_start == 946681200
    assert d.request.timestamp_end == 946681201
    assert d.response is not None
    assert d.response.status_code == 200
    assert d.response.reason == "OK"
    assert d.response.body.value == "message"
    assert d.response.timestamp_start == 946681202
    assert d.response.timestamp_end == 946681203

    client = d.client_conn
    assert client.peername == "127.0.0.1:22"
    assert client.sockname == ":0"
    assert client.tls
    assert client.tls_version == "TLSv1.2"
    assert client.cipher == "cipher"
    assert client.sni == "address"
    assert client.alpn == "http/1.1"
    assert client.proxy_mode == "regular"
    assert client.timestamp_start == 946681200
    assert client.timestamp_end == 946681206

    server = d.server_conn
    assert server.address == "address:22"
    assert server.peername == "192.168.0.1:22"
    assert server.sockname == "address:22"
    assert server.tls
    assert server.alpn is None
    assert server.cipher is None

    assert d.websocket is None
    assert d.messages is None
    assert d.dns_request is None
    assert d.dns_response is None
    assert d.error is None


def test_detail_without_response() -> None:
    d = detail(tflow.tflow(), BodyFormat.AUTO, 1024, 200)
    assert d.request is not None
    assert d.response is None
    assert d.duration_ms is None


def test_detail_error_and_trailers() -> None:
    response = tutils.tresp(trailers=http.Headers([(b"X-Trailer", b"1")]))
    d = detail(tflow.tflow(resp=response, err=True), BodyFormat.AUTO, 1024, 200)
    assert d.error == ErrorView(message="error", timestamp=946681207)
    assert d.response is not None
    assert d.response.trailers == [HeaderField(name="X-Trailer", value="1")]


def test_detail_streamed_body_is_unavailable() -> None:
    f = tflow.tflow(resp=True)
    assert f.response is not None
    f.response.raw_content = None
    d = detail(f, BodyFormat.AUTO, 1024, 200)
    assert d.response is not None
    assert not d.response.body.available
    assert d.response.body.value is None
    assert d.response.body.size == 0


def test_detail_binary_body_formats() -> None:
    f = tflow.tflow(resp=http.Response.make(200, PNG, {"Content-Type": "image/png"}))
    auto = detail(f, BodyFormat.AUTO, 4096, 200)
    assert auto.response is not None
    assert auto.response.body.binary
    assert auto.response.body.encoding is BodyEncoding.BASE64
    assert base64.b64decode(auto.response.body.value or "") == PNG

    truncated = detail(f, BodyFormat.BASE64, 10, 200)
    assert truncated.response is not None
    assert truncated.response.body.size == len(PNG)
    assert truncated.response.body.truncated
    assert base64.b64decode(truncated.response.body.value or "") == PNG[:10]

    hexed = detail(f, BodyFormat.HEX, 4, 200)
    assert hexed.response is not None
    assert hexed.response.body.value == PNG[:4].hex()

    omitted = detail(f, BodyFormat.NONE, 4096, 200)
    assert omitted.response is not None
    assert omitted.response.body.encoding is BodyEncoding.NONE
    assert omitted.response.body.value is None
    assert omitted.response.body.size == len(PNG)

    text = detail(f, BodyFormat.TEXT, 4096, 200)
    assert text.response is not None
    assert text.response.body.encoding is BodyEncoding.TEXT


def test_detail_ipv6_peer() -> None:
    # A 4-tuple peername from an IPv6 connection must not break the serialization.
    client = tflow.tclient_conn()
    client.peername = ("::1", 51000, 0, 0)  # pyrefly: ignore[bad-assignment]
    server = tflow.tserver_conn()
    server.peername = ("2001:db8::2", 443, 0, 0)  # pyrefly: ignore[bad-assignment]
    d = detail(tflow.tflow(client_conn=client, server_conn=server), BodyFormat.AUTO, 1024, 200)
    assert d.client_conn.peername == "[::1]:51000"
    assert d.server_conn.peername == "[2001:db8::2]:443"
    assert d.model_dump_json()


def test_detail_websocket_messages() -> None:
    d = detail(tflow.tflow(resp=True, ws=True), BodyFormat.AUTO, 1024, 200)
    assert d.websocket is not None
    assert d.websocket.message_count == 3
    assert d.websocket.closed_by_client is False
    assert d.websocket.close_code == 1000
    assert d.websocket.close_reason == "Close Reason"
    assert d.websocket.timestamp_end == 946681205
    first, second, third = d.websocket.messages
    assert (first.index, first.from_client, first.type) == (0, True, "binary")
    assert first.body.value == "hello binary"
    assert (second.index, second.from_client, second.type) == (1, True, "text")
    assert (third.index, third.from_client, third.type) == (2, False, "text")
    assert third.body.value == "it's me"
    assert not first.dropped
    assert not first.injected
    assert not d.websocket.messages_truncated


def test_detail_websocket_messages_truncated() -> None:
    d = detail(tflow.tflow(resp=True, ws=True), BodyFormat.AUTO, 1024, 2)
    assert d.websocket is not None
    assert d.websocket.message_count == 3
    assert d.websocket.messages_truncated
    # The newest two entries, with their original indexes into the full list.
    assert [(m.index, m.body.value) for m in d.websocket.messages] == [
        (1, "hello text"),
        (2, "it's me"),
    ]

    none = detail(tflow.tflow(resp=True, ws=True), BodyFormat.AUTO, 1024, 0)
    assert none.websocket is not None
    assert none.websocket.messages == []
    assert none.websocket.messages_truncated
    assert none.websocket.message_count == 3


def test_detail_stream_messages_truncated() -> None:
    flow = tflow.ttcpflow()
    d = detail(flow, BodyFormat.AUTO, 1024, 1)
    assert d.messages is not None
    assert d.messages_truncated
    assert [(m.index, m.body.value) for m in d.messages] == [(1, "it's me")]

    # 0 means no messages at all — `[-0:]` must not return the whole list.
    none = detail(flow, BodyFormat.AUTO, 1024, 0)
    assert none.messages == []
    assert none.messages_truncated

    full = detail(flow, BodyFormat.AUTO, 1024, 200)
    assert full.messages is not None
    assert not full.messages_truncated
    assert len(full.messages) == 2


def test_detail_tcp_and_udp_messages() -> None:
    tcp = detail(tflow.ttcpflow(), BodyFormat.AUTO, 1024, 200)
    assert tcp.type == "tcp"
    assert tcp.request is None
    assert tcp.response is None
    assert tcp.messages is not None
    assert [(m.index, m.from_client, m.body.value) for m in tcp.messages] == [
        (0, True, "hello"),
        (1, False, "it's me"),
    ]
    assert tcp.timestamp_end == 946681206

    udp = detail(tflow.tudpflow(), BodyFormat.AUTO, 1024, 200)
    assert udp.type == "udp"
    assert udp.messages is not None
    assert len(udp.messages) == 2


def test_detail_dns_flow() -> None:
    d = detail(tflow.tdnsflow(resp=True), BodyFormat.AUTO, 1024, 200)
    assert d.type == "dns"
    assert d.request is None
    assert d.dns_request is not None
    assert d.dns_request.id == 42
    assert d.dns_request.query
    assert d.dns_request.op_code == "QUERY"
    assert d.dns_request.response_code == "NOERROR"
    assert d.dns_request.recursion_desired
    assert not d.dns_request.authoritative_answer
    assert not d.dns_request.truncation
    assert not d.dns_request.recursion_available
    assert d.dns_request.timestamp == 946681200
    assert [(q.name, q.type, q.dns_class) for q in d.dns_request.questions] == [
        ("dns.google", "A", "IN")
    ]
    assert d.dns_response is not None
    assert not d.dns_response.query
    assert [r.data for r in d.dns_response.answers] == ["8.8.8.8", "8.8.4.4"]
    assert d.dns_response.answers[0].ttl == 32
    assert d.timestamp_end == 946681201


def test_detail_dns_record_payloads() -> None:
    https = dns.ResourceRecord.HTTPS(
        "example.com",
        https_records.HTTPSRecord(priority=1, target_name="svc.example.com", params={}),
        ttl=60,
    )
    unknown = dns.ResourceRecord("example.com", 1234, dns_classes.IN, 60, b"\x01\x02")
    f = tflow.tdnsflow(resp=tutils.tdnsresp(answers=[https, unknown]))
    d = detail(f, BodyFormat.AUTO, 1024, 200)
    assert d.dns_response is not None
    assert d.dns_response.answers[0].data == '{"target_name":"svc.example.com","priority":1}'
    assert d.dns_response.answers[1].type == "TYPE(1234)"
    assert d.dns_response.answers[1].data == "0x0102"


def test_detail_dns_without_response() -> None:
    d = detail(tflow.tdnsflow(), BodyFormat.AUTO, 1024, 200)
    assert d.dns_request is not None
    assert d.dns_response is None
    assert d.timestamp_end is None


def test_detail_unknown_flow_type() -> None:
    d = detail(tflow.tdummyflow(), BodyFormat.AUTO, 1024, 200)
    assert d.type == "dummy"
    assert d.request is None
    assert d.response is None
    assert d.messages is None
    assert d.dns_request is None


def test_detail_is_json_serializable_with_invalid_utf8() -> None:
    f = tflow.tflow(req=tutils.treq(path=b"/\xff\xfe"))
    d = detail(f, BodyFormat.AUTO, 1024, 200)
    assert d.request is not None
    assert d.request.path == "/\ufffd\ufffd"
    assert json.loads(d.model_dump_json())["request"]["path"] == "/\ufffd\ufffd"
