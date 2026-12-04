"""Wire format of the agent API.

These models are the contract between the mitmproxy addon, which fills them in,
and the CLI, which parses them.  Nothing here may import mitmproxy: the CLI has
to stay usable from an environment that only has the package itself.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel
from pydantic import ConfigDict
from pydantic import Field

TOKEN_SCHEME = "mitmproxy-"
"""The agent API's bearer tokens are ``Authorization: Bearer mitmproxy-<psk>``."""

DEFAULT_LIMIT = 100
MAX_LIMIT = 1000
MAX_WAIT_SECONDS = 300.0
DEFAULT_MAX_BODY_BYTES = 64 * 1024
MAX_MAX_BODY_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_MESSAGES = 200
MAX_MAX_MESSAGES = 10000


class ApiModel(BaseModel):
    """Base class of every payload.  Unknown fields are rejected on both sides."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class SortOrder(StrEnum):
    """Order of ``flows list`` results, by the time the flow was created."""

    ASC = "asc"
    DESC = "desc"


class BodyFormat(StrEnum):
    """How message bodies are represented inside JSON."""

    AUTO = "auto"
    TEXT = "text"
    BASE64 = "base64"
    HEX = "hex"
    NONE = "none"


class BodyEncoding(StrEnum):
    """The encoding that was actually used for a body value."""

    NONE = "none"
    TEXT = "text"
    BASE64 = "base64"
    HEX = "hex"


class BodyWireFormat(StrEnum):
    """Representations offered by the raw body endpoints."""

    RAW = "raw"
    DECODED = "decoded"
    TEXT = "text"
    BASE64 = "base64"
    HEX = "hex"


class MessagePart(StrEnum):
    """Which message of a flow a body belongs to."""

    REQUEST = "request"
    RESPONSE = "response"


class ErrorCode(StrEnum):
    """Machine-readable reason of a failed API call."""

    NOT_FOUND = "not_found"
    NO_RESPONSE = "no_response"
    BODY_UNAVAILABLE = "body_unavailable"
    INVALID_FILTER = "invalid_filter"
    INVALID_PARAMETER = "invalid_parameter"
    UNSUPPORTED_FLOW_TYPE = "unsupported_flow_type"
    FLOW_STORE_UNAVAILABLE = "flow_store_unavailable"
    UNAUTHORIZED = "unauthorized"
    INTERNAL_ERROR = "internal_error"


class HeaderField(ApiModel):
    name: str
    value: str


class BodyView(ApiModel):
    """A message body in a form that JSON can carry."""

    available: bool = Field(
        description=(
            "False when mitmproxy holds no body bytes, e.g. because the message was streamed."
        )
    )
    size: int = Field(description="Size of the decoded body in bytes; 0 when unavailable.")
    content_type: str | None
    encoding: BodyEncoding
    binary: bool = Field(description="True when the body does not look like text.")
    truncated: bool = Field(
        description="True when ``value`` holds only the first bytes of the body."
    )
    value: str | None = Field(
        description=(
            "The body in ``encoding``, at most max_body_bytes long; "
            "null without a body or with encoding none."
        )
    )


class RequestView(ApiModel):
    method: str
    url: str
    http_version: str
    scheme: str
    host: str
    port: int
    path: str
    headers: list[HeaderField]
    trailers: list[HeaderField]
    body: BodyView
    timestamp_start: float
    timestamp_end: float | None


class ResponseView(ApiModel):
    http_version: str
    status_code: int
    reason: str
    headers: list[HeaderField]
    trailers: list[HeaderField]
    body: BodyView
    timestamp_start: float
    timestamp_end: float | None


class ConnectionView(ApiModel):
    """Metadata of one side of a proxied connection."""

    id: str
    peername: str | None = Field(description="Remote address as ip:port.")
    sockname: str | None = Field(description="Local address as ip:port.")
    tls: bool = Field(description="True once the TLS handshake has completed.")
    tls_version: str | None
    cipher: str | None
    sni: str | None
    alpn: str | None
    timestamp_start: float | None
    timestamp_end: float | None


class ClientConnectionView(ConnectionView):
    proxy_mode: str = Field(
        description="mitmproxy mode the client connected through, e.g. regular."
    )


class ServerConnectionView(ConnectionView):
    address: str | None = Field(
        description="Address mitmproxy was asked to connect to, as host:port."
    )


class ErrorView(ApiModel):
    message: str
    timestamp: float


class WebSocketMessageView(ApiModel):
    index: int
    from_client: bool
    type: Literal["text", "binary"]
    timestamp: float
    dropped: bool
    injected: bool
    body: BodyView


class WebSocketView(ApiModel):
    message_count: int
    closed_by_client: bool | None
    close_code: int | None
    close_reason: str | None
    timestamp_end: float | None
    messages_truncated: bool = Field(
        description="True when ``messages`` holds only the last max_messages entries."
    )
    messages: list[WebSocketMessageView]


class StreamMessageView(ApiModel):
    """One chunk of a TCP or UDP flow."""

    index: int
    from_client: bool
    timestamp: float
    body: BodyView


class DnsQuestionView(ApiModel):
    name: str
    type: str
    dns_class: str


class DnsRecordView(ApiModel):
    name: str
    type: str
    dns_class: str
    ttl: int
    data: str = Field(description="Record payload as text, or a JSON object for HTTPS records.")


class DnsMessageView(ApiModel):
    id: int
    query: bool
    op_code: str
    response_code: str
    authoritative_answer: bool
    truncation: bool
    recursion_desired: bool
    recursion_available: bool
    questions: list[DnsQuestionView]
    answers: list[DnsRecordView]
    authorities: list[DnsRecordView]
    additionals: list[DnsRecordView]
    timestamp: float | None


class RequestSummary(ApiModel):
    method: str
    url: str
    http_version: str
    host: str
    port: int
    path: str
    body_size: int | None = Field(
        description=(
            "Size of the body as it went over the wire; null when mitmproxy holds no body bytes."
        ),
    )


class ResponseSummary(ApiModel):
    status_code: int
    reason: str
    body_size: int | None = Field(
        description=(
            "Size of the body as it went over the wire; null when mitmproxy holds no body bytes."
        ),
    )


class FlowSummary(ApiModel):
    """One line of a flow listing."""

    id: str
    type: str = Field(description="Flow type: http, tcp, udp or dns.")
    timestamp_created: float
    timestamp_start: float
    timestamp_end: float | None
    duration_ms: float | None = Field(
        description="Start to end of the flow; null while it is incomplete."
    )
    client: str | None
    server: str | None
    tls: bool = Field(description="True when the server connection is TLS-protected.")
    request: RequestSummary | None
    response: ResponseSummary | None
    error: str | None
    marked: str | None
    comment: str
    intercepted: bool
    live: bool
    is_replay: str | None
    messages: int | None = Field(
        description=(
            "Number of WebSocket (http) or stream (tcp, udp) messages; null when not applicable."
        ),
    )


class FlowDetail(ApiModel):
    """Everything the addon knows about one flow."""

    id: str
    type: str
    timestamp_created: float
    timestamp_start: float
    timestamp_end: float | None
    duration_ms: float | None
    client_conn: ClientConnectionView
    server_conn: ServerConnectionView
    request: RequestView | None = Field(description="HTTP request; null for other flow types.")
    response: ResponseView | None = Field(description="HTTP response; null when there is none yet.")
    websocket: WebSocketView | None
    messages: list[StreamMessageView] | None = Field(
        description="TCP and UDP messages; null for other flow types."
    )
    messages_truncated: bool = Field(
        default=False,
        description="True when ``messages`` holds only the last max_messages entries.",
    )
    dns_request: DnsMessageView | None
    dns_response: DnsMessageView | None
    error: ErrorView | None
    marked: str | None
    comment: str
    intercepted: bool
    live: bool
    is_replay: str | None


class FlowList(ApiModel):
    flows: list[FlowSummary]
    total: int = Field(
        description="Number of flows matching the filter, ignoring limit and offset."
    )
    limit: int
    offset: int
    order: SortOrder
    filter: str | None


class ApiAddressView(ApiModel):
    transport: Literal["unix", "http"]
    path: str | None
    host: str | None
    port: int | None


class ProxyServerView(ApiModel):
    mode: str = Field(description="Proxy mode spec, e.g. regular or reverse:http://localhost:8000.")
    listen: list[str] = Field(description="Addresses the proxy accepts connections on, as ip:port.")


class StatusView(ApiModel):
    api_version: str
    addon_version: str
    mitmproxy_version: str
    pid: int
    started_at: float
    api: ApiAddressView | None = Field(
        description="Where the API listens; null while it is not serving."
    )
    proxy: list[ProxyServerView]
    flow_count: int | None = Field(
        description="Number of captured flows; null when the flow store is unavailable."
    )
    view_filter: str | None = Field(description="Filter the mitmproxy UI currently applies.")
    store_streamed_bodies: bool = Field(
        description=(
            "mitmproxy's store_streamed_bodies option: with it off, bodies that were streamed"
            " through are not stored and cannot be read."
        )
    )


class ErrorBody(ApiModel):
    code: ErrorCode
    message: str
    flow_id: str | None = None
    parameter: str | None = None


class ApiError(ApiModel):
    error: ErrorBody


class ParameterDoc(ApiModel):
    name: str
    location: Literal["query", "path"]
    type: str
    required: bool
    default: str | None = None
    choices: list[str] = Field(default_factory=list)
    description: str


class EndpointDoc(ApiModel):
    method: Literal["GET"]
    path: str
    summary: str
    parameters: list[ParameterDoc]


class ApiSchema(ApiModel):
    api_version: str
    endpoints: list[EndpointDoc]


class FlowListQuery(ApiModel):
    """Query parameters of ``GET /flows``."""

    filter: str | None = Field(
        default=None, description="mitmproxy filter expression, e.g. '~m POST & ~u example.com'."
    )
    limit: int = Field(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT)
    offset: int = Field(default=0, ge=0)
    order: SortOrder = SortOrder.ASC
    wait: float = Field(
        default=0.0,
        ge=0.0,
        le=MAX_WAIT_SECONDS,
        description="Seconds to wait for the first matching flow before answering.",
    )


class FlowDetailQuery(ApiModel):
    """Query parameters of ``GET /flows/{flow_id}``."""

    body: BodyFormat = BodyFormat.AUTO
    max_body_bytes: int = Field(default=DEFAULT_MAX_BODY_BYTES, ge=0, le=MAX_MAX_BODY_BYTES)
    max_messages: int = Field(
        default=DEFAULT_MAX_MESSAGES,
        ge=0,
        le=MAX_MAX_MESSAGES,
        description=(
            "Truncate the WebSocket and TCP/UDP message list to the newest entries; "
            "0 returns no messages at all, only the count and messages_truncated."
        ),
    )


class FlowBodyQuery(ApiModel):
    """Query parameters of the raw body endpoints."""

    format: BodyWireFormat = BodyWireFormat.DECODED
