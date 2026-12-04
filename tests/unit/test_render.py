"""The text renderer."""

from __future__ import annotations

from mitmproxy import http
from mitmproxy.test import tflow

from mitmproxy_cli.api.flows import detail
from mitmproxy_cli.api.flows import summarize
from mitmproxy_cli.cli.main import cli
from mitmproxy_cli.cli.render import render_flow_detail
from mitmproxy_cli.cli.render import render_flow_list
from mitmproxy_cli.cli.render import render_manifest
from mitmproxy_cli.cli.render import render_schema
from mitmproxy_cli.cli.render import render_status
from mitmproxy_cli.models import ApiAddressView
from mitmproxy_cli.models import BodyFormat
from mitmproxy_cli.models import FlowList
from mitmproxy_cli.models import SortOrder
from mitmproxy_cli.models import StatusView

PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4


def make_status(**overrides: object) -> StatusView:
    values: dict[str, object] = {
        "api_version": "1",
        "addon_version": "0.1.0",
        "mitmproxy_version": "12.3.1",
        "pid": 42,
        "started_at": 1000.0,
        "api": None,
        "proxy": [],
        "flow_count": None,
        "view_filter": None,
        "store_streamed_bodies": False,
    }
    values.update(overrides)
    return StatusView.model_validate(values)


def test_render_status_without_a_proxy() -> None:
    lines = render_status(make_status()).splitlines()
    assert "mitmproxy 12.3.1 (pid 42)" in lines[0]
    assert "API:    not serving" in lines
    assert "Flows:  unavailable" in lines


def test_render_status_with_everything() -> None:
    from mitmproxy_cli.models import ProxyServerView

    status = make_status(
        api=ApiAddressView(transport="unix", path="/tmp/x.sock", host=None, port=None),
        proxy=[ProxyServerView(mode="regular", listen=["127.0.0.1:8080"])],
        flow_count=7,
        view_filter="~u example.com",
        store_streamed_bodies=True,
    )
    text = render_status(status)
    assert "API:    unix /tmp/x.sock" in text
    assert "Proxy:  regular on 127.0.0.1:8080" in text
    assert "Flows:  7" in text
    assert "Filter: ~u example.com" in text

    http_status = make_status(
        api=ApiAddressView(transport="http", path=None, host="localhost", port=18765)
    )
    assert "API:    http localhost:18765" in render_status(http_status)


def make_list(flow_count: int, **overrides: object) -> FlowList:
    summaries = [summarize(tflow.tflow(resp=True)) for _ in range(flow_count)]
    values: dict[str, object] = {
        "flows": summaries,
        "total": flow_count,
        "limit": flow_count,
        "offset": 0,
        "order": SortOrder.ASC,
        "filter": None,
    }
    values.update(overrides)
    return FlowList.model_validate(values)


def test_render_flow_list() -> None:
    result = make_list(2)
    text = render_flow_list(result)
    assert "INDEX" in text and "ID" in text and "URL" in text
    assert "http://address:22/path" in text
    assert "# 2 of 2 flows" in text


def test_render_flow_list_offset_indexes_the_rows() -> None:
    result = make_list(1, offset=41)
    assert render_flow_list(result).splitlines()[1].startswith("   41  ")


def test_render_flow_list_footer_mentions_filter() -> None:
    text = render_flow_list(make_list(0, total=0, limit=10, filter="~m POST"))
    assert "0 of 0 flows matching '~m POST'" in text


def test_render_flow_detail_http() -> None:
    text = render_flow_detail(
        detail(tflow.tflow(resp=True), BodyFormat.AUTO, 1024, 200), BodyFormat.AUTO
    )
    assert "GET /path HTTP/1.1" in text
    assert "header: qvalue" in text
    assert "content" in text
    assert "HTTP/1.1 200 OK" in text
    assert "message" in text
    assert "TLS yes" in text


def test_render_flow_detail_binary_body_is_replaced() -> None:
    response = http.Response.make(200, PNG, {"Content-Type": "image/png"})
    text = render_flow_detail(
        detail(tflow.tflow(resp=response), BodyFormat.AUTO, 1024, 200), BodyFormat.AUTO
    )
    assert "binary body" in text
    assert "flow body" in text  # tells the agent what to run instead


def test_render_flow_detail_binary_body_with_explicit_base64_shows_bytes() -> None:
    import base64

    response = http.Response.make(200, b"\x00\x01", {"Content-Type": "image/png"})
    text = render_flow_detail(
        detail(tflow.tflow(resp=response), BodyFormat.BASE64, 1024, 200), BodyFormat.BASE64
    )
    assert base64.b64encode(b"\x00\x01").decode() in text


def test_render_flow_detail_without_response() -> None:
    text = render_flow_detail(detail(tflow.tflow(), BodyFormat.AUTO, 1024, 200), BodyFormat.AUTO)
    assert "[no response yet]" in text


def test_render_flow_detail_body_unavailable_and_omitted() -> None:
    streamed = tflow.tflow(resp=http.Response.make())
    assert streamed.response is not None
    streamed.response.raw_content = None
    text = render_flow_detail(detail(streamed, BodyFormat.AUTO, 1024, 200), BodyFormat.AUTO)
    assert "mitmproxy holds no body bytes" in text

    text = render_flow_detail(
        detail(tflow.tflow(resp=True), BodyFormat.NONE, 4, 200), BodyFormat.NONE
    )
    assert "[body omitted: 7 bytes]" in text


def test_render_flow_detail_truncated() -> None:
    text = render_flow_detail(
        detail(tflow.tflow(resp=http.Response.make(200, b"0123456789")), BodyFormat.TEXT, 4, 200),
        BodyFormat.TEXT,
    )
    assert "0123" in text
    assert "[truncated: 10 bytes in total]" in text


def test_render_flow_detail_error_websocket_and_streams() -> None:
    text = render_flow_detail(
        detail(tflow.tflow(resp=True, err=True, ws=True), BodyFormat.AUTO, 1024, 200),
        BodyFormat.AUTO,
    )
    assert "Error: error" in text
    assert "--- WebSocket (3 messages, closed by server) ---" in text
    assert "client -> server binary" in text
    assert "server -> client text" in text
    assert "hello binary" in text
    assert "it's me" in text

    text = render_flow_detail(detail(tflow.ttcpflow(), BodyFormat.AUTO, 1024, 200), BodyFormat.AUTO)
    assert "--- Messages (2) ---" in text
    assert "hello" in text


def test_render_truncated_message_lists() -> None:
    ws = render_flow_detail(
        detail(tflow.tflow(resp=True, ws=True), BodyFormat.AUTO, 1024, 1), BodyFormat.AUTO
    )
    assert "--- WebSocket (3 messages, showing the newest 1, closed by server) ---" in ws

    stream = render_flow_detail(detail(tflow.ttcpflow(), BodyFormat.AUTO, 1024, 1), BodyFormat.AUTO)
    assert "--- Messages (1, showing the newest 1) ---" in stream


def test_render_flow_detail_dns() -> None:
    text = render_flow_detail(
        detail(tflow.tdnsflow(resp=True), BodyFormat.AUTO, 1024, 200), BodyFormat.AUTO
    )
    assert "--- DNS request ---" in text
    assert "? dns.google A IN" in text
    assert "answer: dns.google A IN ttl=32 8.8.8.8" in text


def test_render_manifest() -> None:
    from mitmproxy_cli.cli.manifest import build_manifest

    text = render_manifest(build_manifest(cli))
    assert "usage: mitmproxy-cli" in text
    assert "Global options:" in text
    assert "Commands:" in text
    assert "Exit codes:" in text
    assert "flow show" in text


def test_render_schema() -> None:
    from mitmproxy_cli.api.schema import build_schema

    text = render_schema(build_schema())
    assert "API v1" in text
    assert "/api/v1/flows" in text
    assert "flow_id" in text
