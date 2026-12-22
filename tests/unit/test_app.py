"""The API endpoints, exercised over a real socket with the real client."""

from __future__ import annotations

import base64
from collections.abc import Iterator
import gzip
import os
import threading
import time

import httpx2
from mitmproxy import http
from mitmproxy.test import tflow
import mitmproxy.version
import pytest

from mitmproxy_cli import __version__
from mitmproxy_cli.cli.client import ApiClient
from mitmproxy_cli.cli.errors import CliError
from mitmproxy_cli.cli.errors import ExitCode
from mitmproxy_cli.endpoints import API_VERSION
from mitmproxy_cli.endpoints import FLOW_PATH
from mitmproxy_cli.endpoints import FLOWS_PATH
from mitmproxy_cli.endpoints import REQUEST_BODY_PATH
from mitmproxy_cli.endpoints import RESPONSE_BODY_PATH
from mitmproxy_cli.endpoints import SCHEMA_PATH
from mitmproxy_cli.endpoints import STATUS_PATH
from mitmproxy_cli.endpoints import VERSION_HEADER
from mitmproxy_cli.endpoints import flow_path
from mitmproxy_cli.endpoints import request_body_path
from mitmproxy_cli.endpoints import response_body_path
from mitmproxy_cli.models import BodyEncoding
from mitmproxy_cli.models import BodyFormat
from mitmproxy_cli.models import BodyWireFormat
from mitmproxy_cli.models import ErrorCode
from mitmproxy_cli.models import FlowBodyQuery
from mitmproxy_cli.models import FlowDetailQuery
from mitmproxy_cli.models import FlowListQuery
from mitmproxy_cli.models import MessagePart
from mitmproxy_cli.models import SortOrder
from tests.support import ApiHarness
from tests.support import unix_socket_path

PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4


@pytest.fixture
def client(api: ApiHarness) -> Iterator[ApiClient]:
    with ApiClient(api.address) as client:
        yield client


@pytest.fixture
def raw(api: ApiHarness) -> Iterator[httpx2.Client]:
    """An untyped client, for checking status codes and headers."""
    with httpx2.Client(
        transport=httpx2.HTTPTransport(uds=unix_socket_path(api.address)),
        base_url="http://mitmproxy",
        timeout=10,
    ) as client:
        yield client


def binary_flow() -> http.HTTPFlow:
    return tflow.tflow(resp=http.Response.make(200, PNG, {"Content-Type": "image/png"}))


def post_flow() -> http.HTTPFlow:
    request = http.Request.make(
        "POST",
        "http://example.com/api/items",
        content=b'{"name": "x"}',
        headers=http.Headers([(b"Content-Type", b"application/json")]),
    )
    response = http.Response.make(201, b"created", {"Content-Type": "text/plain"})
    return tflow.tflow(req=request, resp=response)


def gzipped_flow() -> http.HTTPFlow:
    response = http.Response.make(
        200, headers={"Content-Type": "text/plain", "Content-Encoding": "gzip"}
    )
    response.raw_content = gzip.compress(b"compressed text")
    return tflow.tflow(resp=response)


def error_code(response: httpx2.Response) -> str:
    return str(response.json()["error"]["code"])


def test_status(api: ApiHarness, client: ApiClient) -> None:
    api.source.flows.append(tflow.tflow(resp=True))
    status = client.status()
    assert status.api_version == API_VERSION
    assert status.addon_version == __version__
    assert status.mitmproxy_version == mitmproxy.version.VERSION
    assert status.pid == os.getpid()
    assert status.api is not None
    assert status.api.transport == "unix"
    assert status.api.path == unix_socket_path(api.address)
    assert status.api.host is None
    assert status.api.port is None
    assert [(p.mode, p.listen) for p in status.proxy] == [("regular", ["127.0.0.1:8080"])]
    assert status.flow_count == 1
    assert status.view_filter is None


def test_status_without_a_flow_store(api: ApiHarness, client: ApiClient) -> None:
    api.context.flows = lambda: None
    api.context.view_filter = lambda: "~u example.com"
    status = client.status()
    assert status.flow_count is None
    assert status.view_filter == "~u example.com"


def test_list_flows_is_empty_at_first(client: ApiClient) -> None:
    result = client.list_flows(FlowListQuery())
    assert result.flows == []
    assert (result.total, result.limit, result.offset) == (0, 100, 0)
    assert result.order is SortOrder.ASC
    assert result.filter is None


def test_list_flows_paginates_and_orders(api: ApiHarness, client: ApiClient) -> None:
    flows = [tflow.tflow(resp=True) for _ in range(5)]
    for index, f in enumerate(flows):
        f.timestamp_created = 1000.0 + index
    api.source.flows.extend(flows)

    page = client.list_flows(FlowListQuery(limit=2, offset=1))
    assert [f.id for f in page.flows] == [flows[1].id, flows[2].id]
    assert (page.total, page.limit, page.offset) == (5, 2, 1)

    newest = client.list_flows(FlowListQuery(limit=2, order=SortOrder.DESC))
    assert [f.id for f in newest.flows] == [flows[4].id, flows[3].id]
    assert newest.order is SortOrder.DESC


def test_list_flows_filters(api: ApiHarness, client: ApiClient) -> None:
    post = post_flow()
    api.source.flows.extend([tflow.tflow(resp=True), post, tflow.ttcpflow()])

    result = client.list_flows(FlowListQuery(filter="~m POST"))
    assert [f.id for f in result.flows] == [post.id]
    assert result.total == 1
    assert result.filter == "~m POST"

    assert client.list_flows(FlowListQuery(filter="~m POST & ~u /api/")).total == 1
    assert client.list_flows(FlowListQuery(filter="~m GET")).total == 1
    assert client.list_flows(FlowListQuery(filter="~m PUT")).total == 0


def test_list_flows_waits_for_a_match(api: ApiHarness, client: ApiClient) -> None:
    late = post_flow()

    def add_later() -> None:
        time.sleep(0.3)
        api.source.flows.append(late)

    threading.Thread(target=add_later, daemon=True).start()
    result = client.list_flows(FlowListQuery(filter="~m POST", wait=10))
    assert [f.id for f in result.flows] == [late.id]


def test_list_flows_wait_gives_up(api: ApiHarness, client: ApiClient) -> None:
    started = time.monotonic()
    result = client.list_flows(FlowListQuery(filter="~m POST", wait=0.3))
    assert result.flows == []
    assert time.monotonic() - started >= 0.3


def test_list_flows_rejects_bad_parameters(raw: httpx2.Client) -> None:
    invalid_filter = raw.get(FLOWS_PATH, params={"filter": "~m"})
    assert invalid_filter.status_code == 400
    assert error_code(invalid_filter) == ErrorCode.INVALID_FILTER
    assert invalid_filter.json()["error"]["parameter"] == "filter"

    # An empty filter is the same as no filter.
    assert raw.get(FLOWS_PATH, params={"filter": ""}).json()["filter"] == ""

    bad_limit = raw.get(FLOWS_PATH, params={"limit": "0"})
    assert bad_limit.status_code == 400
    assert error_code(bad_limit) == ErrorCode.INVALID_PARAMETER
    assert bad_limit.json()["error"]["parameter"] == "limit"
    assert "greater than or equal to 1" in bad_limit.json()["error"]["message"]

    assert raw.get(FLOWS_PATH, params={"limit": "many"}).status_code == 400
    assert raw.get(FLOWS_PATH, params={"order": "sideways"}).status_code == 400
    assert raw.get(FLOWS_PATH, params={"wait": "-1"}).status_code == 400

    unknown = raw.get(FLOWS_PATH, params={"filtr": "~m POST"})
    assert unknown.status_code == 400
    assert "filtr" in unknown.json()["error"]["message"]


def test_get_flow(api: ApiHarness, client: ApiClient) -> None:
    f = post_flow()
    api.source.flows.append(f)

    d = client.get_flow(f.id, FlowDetailQuery())
    assert d.id == f.id
    assert d.type == "http"
    assert d.request is not None
    assert d.request.method == "POST"
    assert d.request.url == "http://example.com/api/items"
    assert d.request.body.encoding is BodyEncoding.TEXT
    assert d.request.body.value == '{"name": "x"}'
    assert d.response is not None
    assert d.response.status_code == 201
    assert d.response.body.value == "created"
    assert d.client_conn.proxy_mode == "regular"
    assert d.server_conn.address == "address:22"


def test_get_flow_body_formats_and_truncation(api: ApiHarness, client: ApiClient) -> None:
    f = binary_flow()
    api.source.flows.append(f)

    auto = client.get_flow(f.id, FlowDetailQuery()).response
    assert auto is not None
    assert auto.body.binary
    assert auto.body.encoding is BodyEncoding.BASE64
    assert base64.b64decode(auto.body.value or "") == PNG

    truncated = client.get_flow(f.id, FlowDetailQuery(max_body_bytes=16)).response
    assert truncated is not None
    assert truncated.body.truncated
    assert truncated.body.size == len(PNG)
    assert base64.b64decode(truncated.body.value or "") == PNG[:16]

    hexed = client.get_flow(f.id, FlowDetailQuery(body=BodyFormat.HEX, max_body_bytes=4)).response
    assert hexed is not None
    assert hexed.body.value == PNG[:4].hex()

    omitted = client.get_flow(f.id, FlowDetailQuery(body=BodyFormat.NONE)).response
    assert omitted is not None
    assert omitted.body.value is None
    assert omitted.body.size == len(PNG)

    as_text = client.get_flow(f.id, FlowDetailQuery(body=BodyFormat.TEXT)).response
    assert as_text is not None
    assert as_text.body.encoding is BodyEncoding.TEXT


def test_get_flow_rejects_bad_parameters(raw: httpx2.Client) -> None:
    response = raw.get(flow_path("missing"), params={"body": "rot13"})
    assert response.status_code == 400
    assert error_code(response) == ErrorCode.INVALID_PARAMETER
    assert raw.get(flow_path("missing"), params={"max_body_bytes": "-1"}).status_code == 400


def test_get_flow_not_found(raw: httpx2.Client) -> None:
    response = raw.get(flow_path("00000000-0000-0000-0000-000000000000"))
    assert response.status_code == 404
    assert error_code(response) == ErrorCode.NOT_FOUND
    assert response.json()["error"]["flow_id"] == "00000000-0000-0000-0000-000000000000"


def test_body_endpoints(api: ApiHarness, raw: httpx2.Client) -> None:
    f = post_flow()
    api.source.flows.append(f)

    response = raw.get(response_body_path(f.id))
    assert response.status_code == 200
    assert response.content == b"created"
    assert response.headers["content-type"] == "text/plain"
    assert response.headers["x-body-format"] == "decoded"
    assert response.headers["x-body-size"] == "7"
    assert "x-body-content-encoding" not in response.headers

    request = raw.get(request_body_path(f.id), params={"format": "text"})
    assert request.content == b'{"name": "x"}'
    assert request.headers["content-type"] == "text/plain; charset=utf-8"

    assert raw.get(request_body_path(f.id), params={"format": "base64"}).content == (
        base64.b64encode(b'{"name": "x"}')
    )
    assert raw.get(request_body_path(f.id), params={"format": "hex"}).content == (
        b'{"name": "x"}'.hex().encode()
    )
    assert raw.get(response_body_path(f.id), params={"format": "nope"}).status_code == 400


def test_body_endpoint_raw_keeps_content_encoding(api: ApiHarness, raw: httpx2.Client) -> None:
    f = gzipped_flow()
    api.source.flows.append(f)

    wire = raw.get(response_body_path(f.id), params={"format": "raw"})
    assert wire.headers["x-body-content-encoding"] == "gzip"
    assert gzip.decompress(wire.content) == b"compressed text"

    decoded = raw.get(response_body_path(f.id), params={"format": "decoded"})
    assert decoded.content == b"compressed text"
    assert "x-body-content-encoding" not in decoded.headers


def test_body_endpoint_failures(api: ApiHarness, raw: httpx2.Client) -> None:
    pending = tflow.tflow()
    streamed = tflow.tflow(resp=True)
    assert streamed.response is not None
    streamed.response.raw_content = None
    api.source.flows.extend([pending, streamed, tflow.ttcpflow()])

    no_response = raw.get(response_body_path(pending.id))
    assert no_response.status_code == 404
    assert error_code(no_response) == ErrorCode.NO_RESPONSE

    unavailable = raw.get(response_body_path(streamed.id))
    assert unavailable.status_code == 404
    assert error_code(unavailable) == ErrorCode.BODY_UNAVAILABLE

    not_http = raw.get(request_body_path(api.source.flows[2].id))
    assert not_http.status_code == 409
    assert error_code(not_http) == ErrorCode.UNSUPPORTED_FLOW_TYPE

    assert raw.get(request_body_path("missing")).status_code == 404


def test_schema_endpoint(client: ApiClient) -> None:
    schema = client.schema()
    assert schema.api_version == API_VERSION
    assert [endpoint.path for endpoint in schema.endpoints] == [
        STATUS_PATH,
        FLOWS_PATH,
        FLOW_PATH,
        REQUEST_BODY_PATH,
        RESPONSE_BODY_PATH,
        SCHEMA_PATH,
    ]


def test_unknown_endpoints_answer_json(raw: httpx2.Client) -> None:
    for response in (raw.get("/api/v1/nope"), raw.post(FLOWS_PATH), raw.get("/")):
        assert response.status_code == 404
        assert response.headers["content-type"] == "application/json"
        assert error_code(response) == ErrorCode.NOT_FOUND
    assert "GET /api/v1/nope" in raw.get("/api/v1/nope").json()["error"]["message"]


def test_every_response_carries_the_api_version(raw: httpx2.Client) -> None:
    assert raw.get(STATUS_PATH).headers[VERSION_HEADER] == API_VERSION
    assert raw.get("/api/v1/nope").headers[VERSION_HEADER] == API_VERSION
    assert raw.get(STATUS_PATH).headers["content-type"] == "application/json"


def test_flow_store_unavailable(api: ApiHarness, raw: httpx2.Client) -> None:
    api.context.flows = lambda: None
    for path in (FLOWS_PATH, flow_path("x"), request_body_path("x")):
        response = raw.get(path)
        assert response.status_code == 503
        assert error_code(response) == ErrorCode.FLOW_STORE_UNAVAILABLE
    assert raw.get(STATUS_PATH).status_code == 200


def test_internal_errors_are_not_leaked(api: ApiHarness, raw: httpx2.Client) -> None:
    def broken() -> None:
        raise RuntimeError("secret detail")

    api.context.flows = broken
    response = raw.get(FLOWS_PATH)
    assert response.status_code == 500
    assert error_code(response) == ErrorCode.INTERNAL_ERROR
    assert "secret detail" not in response.text


def test_client_maps_api_errors_to_exit_codes(api: ApiHarness, client: ApiClient) -> None:
    api.source.flows.append(tflow.ttcpflow())
    with pytest.raises(CliError) as not_found:
        client.get_flow("missing", FlowDetailQuery())
    assert not_found.value.exit_code is ExitCode.NOT_FOUND
    assert not_found.value.code == "not_found"

    with pytest.raises(CliError) as invalid:
        client.list_flows(FlowListQuery(filter="~m"))
    assert invalid.value.exit_code is ExitCode.INVALID_REQUEST

    with pytest.raises(CliError) as unsupported:
        client.get_body(api.source.flows[0].id, MessagePart.REQUEST, FlowBodyQuery())
    assert unsupported.value.exit_code is ExitCode.API_ERROR
    assert unsupported.value.code == "unsupported_flow_type"


def test_client_returns_raw_bytes(api: ApiHarness, client: ApiClient) -> None:
    f = binary_flow()
    api.source.flows.append(f)
    assert client.get_body(f.id, MessagePart.RESPONSE, FlowBodyQuery()) == PNG
    assert (
        client.get_body(f.id, MessagePart.RESPONSE, FlowBodyQuery(format=BodyWireFormat.HEX))
        == PNG.hex().encode()
    )
