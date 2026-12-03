"""Serialising mitmproxy flows into API models."""

from __future__ import annotations

import json

from mitmproxy import connection
from mitmproxy import dns
from mitmproxy import flow
from mitmproxy import http
from mitmproxy import tcp
from mitmproxy import udp
from mitmproxy.net.dns import classes as dns_classes
from mitmproxy.net.dns import op_codes as dns_op_codes
from mitmproxy.net.dns import response_codes as dns_response_codes
from mitmproxy.net.dns import types as dns_types
from mitmproxy.websocket import WebSocketData
from mitmproxy.websocket import WebSocketMessage

from mitmproxy_cli.api.bodies import encode_body
from mitmproxy_cli.api.bodies import message_content_type
from mitmproxy_cli.models import BodyFormat
from mitmproxy_cli.models import ClientConnectionView
from mitmproxy_cli.models import DnsMessageView
from mitmproxy_cli.models import DnsQuestionView
from mitmproxy_cli.models import DnsRecordView
from mitmproxy_cli.models import ErrorView
from mitmproxy_cli.models import FlowDetail
from mitmproxy_cli.models import FlowSummary
from mitmproxy_cli.models import HeaderField
from mitmproxy_cli.models import RequestSummary
from mitmproxy_cli.models import RequestView
from mitmproxy_cli.models import ResponseSummary
from mitmproxy_cli.models import ResponseView
from mitmproxy_cli.models import ServerConnectionView
from mitmproxy_cli.models import StreamMessageView
from mitmproxy_cli.models import WebSocketMessageView
from mitmproxy_cli.models import WebSocketView


def clean(text: str) -> str:
    """Make a string from mitmproxy safe to serialise as JSON.

    Upstream decodes protocol bytes with ``surrogateescape``; lone surrogates
    cannot be encoded as UTF-8, which is what JSON output needs.
    """
    try:
        return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace").decode("utf-8")


def format_address(address: connection.Address | None) -> str | None:
    """Format a peer/listen address as ``host:port``.

    ``connection.Address`` is typed as a 2-tuple, but IPv6 sockets at runtime hand
    out 4-tuples ``(host, port, flowinfo, scope_id)``; the extra members are not
    address-relevant, so they are ignored rather than unpacked.
    """
    if address is None:
        return None
    host = clean(address[0])
    port = address[1]
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _headers(headers: http.Headers | None) -> list[HeaderField]:
    if headers is None:
        return []
    return [
        HeaderField(
            name=clean(name.decode("utf-8", "replace")),
            value=clean(value.decode("utf-8", "replace")),
        )
        for name, value in headers.fields
    ]


def _wire_size(raw_content: bytes | None) -> int | None:
    return len(raw_content) if raw_content is not None else None


def _flow_end(f: flow.Flow) -> float | None:
    if isinstance(f, http.HTTPFlow):
        return f.response.timestamp_end if f.response is not None else None
    if isinstance(f, dns.DNSFlow):
        return f.response.timestamp if f.response is not None else None
    return f.client_conn.timestamp_end


def _duration_ms(start: float, end: float | None) -> float | None:
    return None if end is None else round((end - start) * 1000, 3)


def _server_address(f: flow.Flow) -> str | None:
    server = f.server_conn
    return format_address(server.address if server.address is not None else server.peername)


def _client_view(conn: connection.Client) -> ClientConnectionView:
    return ClientConnectionView(
        id=conn.id,
        peername=format_address(conn.peername),
        sockname=format_address(conn.sockname),
        tls=conn.tls_established,
        tls_version=conn.tls_version,
        cipher=conn.cipher,
        sni=clean(conn.sni) if conn.sni is not None else None,
        alpn=conn.alpn.decode("ascii", "replace") if conn.alpn is not None else None,
        timestamp_start=conn.timestamp_start,
        timestamp_end=conn.timestamp_end,
        proxy_mode=conn.proxy_mode.full_spec,
    )


def _server_view(conn: connection.Server) -> ServerConnectionView:
    return ServerConnectionView(
        id=conn.id,
        peername=format_address(conn.peername),
        sockname=format_address(conn.sockname),
        tls=conn.tls_established,
        tls_version=conn.tls_version,
        cipher=conn.cipher,
        sni=clean(conn.sni) if conn.sni is not None else None,
        alpn=conn.alpn.decode("ascii", "replace") if conn.alpn is not None else None,
        timestamp_start=conn.timestamp_start,
        timestamp_end=conn.timestamp_end,
        address=format_address(conn.address),
    )


def _request_view(
    request: http.Request, body_format: BodyFormat, max_body_bytes: int
) -> RequestView:
    content_type = message_content_type(request)
    return RequestView(
        method=clean(request.method),
        url=clean(request.url),
        http_version=clean(request.http_version),
        scheme=clean(request.scheme),
        host=clean(request.host),
        port=request.port,
        path=clean(request.path),
        headers=_headers(request.headers),
        trailers=_headers(request.trailers),
        body=encode_body(
            request.get_content(strict=False), content_type, body_format, max_body_bytes
        ),
        timestamp_start=request.timestamp_start,
        timestamp_end=request.timestamp_end,
    )


def _response_view(
    response: http.Response, body_format: BodyFormat, max_body_bytes: int
) -> ResponseView:
    content_type = message_content_type(response)
    return ResponseView(
        http_version=clean(response.http_version),
        status_code=response.status_code,
        reason=clean(response.reason),
        headers=_headers(response.headers),
        trailers=_headers(response.trailers),
        body=encode_body(
            response.get_content(strict=False), content_type, body_format, max_body_bytes
        ),
        timestamp_start=response.timestamp_start,
        timestamp_end=response.timestamp_end,
    )


def _websocket_message_view(
    index: int, message: WebSocketMessage, body_format: BodyFormat, max_body_bytes: int
) -> WebSocketMessageView:
    text = message.is_text
    return WebSocketMessageView(
        index=index,
        from_client=message.from_client,
        type="text" if text else "binary",
        timestamp=message.timestamp,
        dropped=message.dropped,
        injected=message.injected,
        body=encode_body(
            message.content,
            "text/plain; charset=utf-8" if text else None,
            body_format,
            max_body_bytes,
        ),
    )


def _websocket_view(
    data: WebSocketData, body_format: BodyFormat, max_body_bytes: int, max_messages: int
) -> WebSocketView:
    total = len(data.messages)
    kept = data.messages[max(0, total - max_messages) :]
    return WebSocketView(
        message_count=total,
        closed_by_client=data.closed_by_client,
        close_code=data.close_code,
        close_reason=data.close_reason,
        timestamp_end=data.timestamp_end,
        messages_truncated=total > max_messages,
        messages=[
            # The newest entries are the ones an agent usually wants; the index
            # stays the position in the full list so the gap stays visible.
            _websocket_message_view(
                total - len(kept) + position, message, body_format, max_body_bytes
            )
            for position, message in enumerate(kept)
        ],
    )


def _stream_message_view(
    index: int,
    message: tcp.TCPMessage | udp.UDPMessage,
    body_format: BodyFormat,
    max_body_bytes: int,
) -> StreamMessageView:
    return StreamMessageView(
        index=index,
        from_client=message.from_client,
        timestamp=message.timestamp,
        body=encode_body(message.content, None, body_format, max_body_bytes),
    )


def _dns_question_view(question: dns.Question) -> DnsQuestionView:
    return DnsQuestionView(
        name=clean(question.name),
        type=dns_types.to_str(question.type),
        dns_class=dns_classes.to_str(question.class_),
    )


def _dns_record_view(record: dns.ResourceRecord) -> DnsRecordView:
    data = record.to_json()["data"]
    return DnsRecordView(
        name=clean(record.name),
        type=dns_types.to_str(record.type),
        dns_class=dns_classes.to_str(record.class_),
        ttl=record.ttl,
        data=clean(data) if isinstance(data, str) else json.dumps(data, separators=(",", ":")),
    )


def _dns_message_view(message: dns.DNSMessage) -> DnsMessageView:
    return DnsMessageView(
        id=message.id,
        query=message.query,
        op_code=dns_op_codes.to_str(message.op_code),
        response_code=dns_response_codes.to_str(message.response_code),
        authoritative_answer=message.authoritative_answer,
        truncation=message.truncation,
        recursion_desired=message.recursion_desired,
        recursion_available=message.recursion_available,
        questions=[_dns_question_view(q) for q in message.questions],
        answers=[_dns_record_view(r) for r in message.answers],
        authorities=[_dns_record_view(r) for r in message.authorities],
        additionals=[_dns_record_view(r) for r in message.additionals],
        timestamp=message.timestamp,
    )


def summarize(f: flow.Flow) -> FlowSummary:
    """One line of a flow listing."""
    start = f.timestamp_start
    end = _flow_end(f)

    request: RequestSummary | None = None
    response: ResponseSummary | None = None
    messages: int | None = None
    if isinstance(f, http.HTTPFlow):
        request = RequestSummary(
            method=clean(f.request.method),
            url=clean(f.request.url),
            http_version=clean(f.request.http_version),
            host=clean(f.request.host),
            port=f.request.port,
            path=clean(f.request.path),
            body_size=_wire_size(f.request.raw_content),
        )
        if f.response is not None:
            response = ResponseSummary(
                status_code=f.response.status_code,
                reason=clean(f.response.reason),
                body_size=_wire_size(f.response.raw_content),
            )
        if f.websocket is not None:
            messages = len(f.websocket.messages)
    elif isinstance(f, (tcp.TCPFlow, udp.UDPFlow)):
        messages = len(f.messages)

    return FlowSummary(
        id=f.id,
        type=f.type,
        timestamp_created=f.timestamp_created,
        timestamp_start=start,
        timestamp_end=end,
        duration_ms=_duration_ms(start, end),
        client=format_address(f.client_conn.peername),
        server=_server_address(f),
        tls=f.server_conn.tls_established,
        request=request,
        response=response,
        error=clean(f.error.msg) if f.error is not None else None,
        marked=f.marked or None,
        comment=clean(f.comment),
        intercepted=f.intercepted,
        live=f.live,
        is_replay=f.is_replay,
        messages=messages,
    )


def detail(
    f: flow.Flow, body_format: BodyFormat, max_body_bytes: int, max_messages: int
) -> FlowDetail:
    """Everything the addon knows about one flow."""
    request: RequestView | None = None
    response: ResponseView | None = None
    websocket: WebSocketView | None = None
    messages: list[StreamMessageView] | None = None
    dns_request: DnsMessageView | None = None
    dns_response: DnsMessageView | None = None
    messages_truncated = False

    if isinstance(f, http.HTTPFlow):
        request = _request_view(f.request, body_format, max_body_bytes)
        if f.response is not None:
            response = _response_view(f.response, body_format, max_body_bytes)
        if f.websocket is not None:
            websocket = _websocket_view(f.websocket, body_format, max_body_bytes, max_messages)
    elif isinstance(f, tcp.TCPFlow):  # noqa: SIM114 - mypy cannot narrow a tuple here
        messages = [
            _stream_message_view(index, message, body_format, max_body_bytes)
            for index, message in enumerate(f.messages)
        ]
    elif isinstance(f, udp.UDPFlow):
        messages = [
            _stream_message_view(index, message, body_format, max_body_bytes)
            for index, message in enumerate(f.messages)
        ]
    elif isinstance(f, dns.DNSFlow):
        dns_request = _dns_message_view(f.request)
        if f.response is not None:
            dns_response = _dns_message_view(f.response)

    if messages is not None and len(messages) > max_messages:
        # Keep the newest entries, preserving their indexes into the full list.
        # `[-0:]` would be the whole list, so 0 is handled explicitly: no messages,
        # only the count and the truncated flag remain.
        messages = messages[-max_messages:] if max_messages > 0 else []
        messages_truncated = True

    start = f.timestamp_start
    end = _flow_end(f)
    return FlowDetail(
        id=f.id,
        type=f.type,
        timestamp_created=f.timestamp_created,
        timestamp_start=start,
        timestamp_end=end,
        duration_ms=_duration_ms(start, end),
        client_conn=_client_view(f.client_conn),
        server_conn=_server_view(f.server_conn),
        request=request,
        response=response,
        websocket=websocket,
        messages=messages,
        messages_truncated=messages_truncated,
        dns_request=dns_request,
        dns_response=dns_response,
        error=(
            ErrorView(message=clean(f.error.msg), timestamp=f.error.timestamp)
            if f.error is not None
            else None
        ),
        marked=f.marked or None,
        comment=clean(f.comment),
        intercepted=f.intercepted,
        live=f.live,
        is_replay=f.is_replay,
    )
