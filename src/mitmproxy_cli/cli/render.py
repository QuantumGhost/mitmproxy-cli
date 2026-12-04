"""Rendering API models: JSON by default, compact text on request.

The text form is for a quick look; anything a script has to parse should use
the JSON form.
"""

from __future__ import annotations

from datetime import UTC
from datetime import datetime

from mitmproxy_cli.cli.manifest import CommandDoc
from mitmproxy_cli.cli.manifest import Manifest
from mitmproxy_cli.cli.manifest import OptionDoc
from mitmproxy_cli.models import ApiAddressView
from mitmproxy_cli.models import ApiModel
from mitmproxy_cli.models import ApiSchema
from mitmproxy_cli.models import BodyEncoding
from mitmproxy_cli.models import BodyFormat
from mitmproxy_cli.models import BodyView
from mitmproxy_cli.models import DnsMessageView
from mitmproxy_cli.models import FlowDetail
from mitmproxy_cli.models import FlowList
from mitmproxy_cli.models import FlowSummary
from mitmproxy_cli.models import HeaderField
from mitmproxy_cli.models import StatusView
from mitmproxy_cli.models import StreamMessageView
from mitmproxy_cli.models import WebSocketMessageView
from mitmproxy_cli.models import WebSocketView


def render_json(model: ApiModel) -> str:
    """Pretty-printed JSON with a trailing newline."""
    return model.model_dump_json(indent=2) + "\n"


def _timestamp(value: float) -> str:
    moment = datetime.fromtimestamp(value, tz=UTC)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _size(value: int | None) -> str:
    return "-" if value is None else str(value)


def _duration(value: float | None) -> str:
    return "-" if value is None else f"{value:.0f}ms"


def _api_address(api: ApiAddressView | None) -> str:
    if api is None:
        return "not serving"
    if api.transport == "unix":
        return f"unix {api.path}"
    return f"http {api.host}:{api.port}"


def render_status(status: StatusView) -> str:
    flows = "unavailable" if status.flow_count is None else str(status.flow_count)
    lines = [
        f"mitmproxy {status.mitmproxy_version} (pid {status.pid}), "
        f"addon {status.addon_version}, API v{status.api_version}",
        f"API:    {_api_address(status.api)}",
    ]
    for server in status.proxy:
        listen = ", ".join(server.listen) or "-"
        lines.append(f"Proxy:  {server.mode} on {listen}")
    lines.append(f"Flows:  {flows}")
    if not status.store_streamed_bodies:
        lines.append(
            "Bodies:  streamed bodies are not stored; set mitmproxy's"
            " store_streamed_bodies=true to make them readable"
        )
    if status.view_filter:
        lines.append(f"Filter: {status.view_filter}")
    return "\n".join(lines)


def _flow_columns(flow: FlowSummary, index: int) -> str:
    if flow.request is not None:
        method = flow.request.method
        url = flow.request.url
    else:
        method = flow.type.upper()
        url = flow.server or ""
    status = str(flow.response.status_code) if flow.response is not None else "-"
    size = _size(flow.response.body_size) if flow.response is not None else "-"
    return (
        f"{index:>5}  {flow.id}  {method:<7}  {status:>6}  {size:>9}  "
        f"{_duration(flow.duration_ms):>9}  {url}"
    )


def render_flow_list(result: FlowList) -> str:
    header = (
        f"{'INDEX':>5}  {'ID':<36}  {'METHOD':<7}  {'STATUS':>6}  {'SIZE':>9}  {'TIME':>9}  URL"
    )
    lines = [header]
    lines += [_flow_columns(flow, result.offset + index) for index, flow in enumerate(result.flows)]
    footer = f"# {len(result.flows)} of {result.total} flows"
    if result.filter:
        footer += f" matching {result.filter!r}"
    lines.append(footer)
    return "\n".join(lines)


def _body_lines(body: BodyView, body_format: BodyFormat) -> list[str]:
    if not body.available:
        return ["[no body: mitmproxy holds no body bytes for this message]"]
    if body.value is None:
        return [f"[body omitted: {body.size} bytes]"]
    if body_format is BodyFormat.AUTO and body.encoding is not BodyEncoding.TEXT:
        return [
            f"[binary body: {body.size} bytes; read it with 'flow body' or --body-format base64]"
        ]
    lines = body.value.split("\n")
    if body.truncated:
        lines.append(f"[truncated: {body.size} bytes in total]")
    return lines


def _header_lines(headers: list[HeaderField]) -> list[str]:
    return [f"{header.name}: {header.value}" for header in headers]


def _direction(from_client: bool) -> str:
    return "client -> server" if from_client else "server -> client"


def _websocket_lines(websocket: WebSocketView, body_format: BodyFormat) -> list[str]:
    closed = (
        "open"
        if websocket.closed_by_client is None
        else ("closed by client" if websocket.closed_by_client else "closed by server")
    )
    shown = (
        f", showing the newest {len(websocket.messages)}" if websocket.messages_truncated else ""
    )
    lines = [f"--- WebSocket ({websocket.message_count} messages{shown}, {closed}) ---"]
    for message in websocket.messages:
        lines += _websocket_message_lines(message, body_format)
    return lines


def _websocket_message_lines(message: WebSocketMessageView, body_format: BodyFormat) -> list[str]:
    flags = "".join(
        [" dropped" if message.dropped else "", " injected" if message.injected else ""]
    )
    lines = [f"[{message.index}] {_direction(message.from_client)} {message.type}{flags}"]
    lines += _body_lines(message.body, body_format)
    return lines


def _stream_lines(
    messages: list[StreamMessageView], truncated: bool, body_format: BodyFormat
) -> list[str]:
    shown = f", showing the newest {len(messages)}" if truncated else ""
    lines = [f"--- Messages ({len(messages)}{shown}) ---"]
    for message in messages:
        lines.append(f"[{message.index}] {_direction(message.from_client)}")
        lines += _body_lines(message.body, body_format)
    return lines


def _dns_lines(title: str, message: DnsMessageView) -> list[str]:
    lines = [
        f"--- {title} ---",
        f"id {message.id}, opcode {message.op_code}, rcode {message.response_code}",
    ]
    lines += [f"? {q.name} {q.type} {q.dns_class}" for q in message.questions]
    for section, records in (
        ("answer", message.answers),
        ("authority", message.authorities),
        ("additional", message.additionals),
    ):
        lines += [
            f"{section}: {r.name} {r.type} {r.dns_class} ttl={r.ttl} {r.data}" for r in records
        ]
    return lines


def render_flow_detail(detail: FlowDetail, body_format: BodyFormat) -> str:
    client = detail.client_conn
    server = detail.server_conn
    lines = [
        f"Flow {detail.id} ({detail.type})",
        f"Started {_timestamp(detail.timestamp_start)}, duration {_duration(detail.duration_ms)}",
        f"Client {client.peername or '-'} -> Server {server.address or server.peername or '-'} "
        f"(mode {client.proxy_mode}, TLS {'yes' if server.tls else 'no'})",
    ]
    if detail.error is not None:
        lines.append(f"Error: {detail.error.message}")
    lines.append("")

    if detail.request is not None:
        request = detail.request
        lines.append("--- Request ---")
        lines.append(f"{request.method} {request.path} {request.http_version}")
        lines += _header_lines(request.headers)
        lines += _header_lines(request.trailers)
        lines.append("")
        lines += _body_lines(request.body, body_format)

    if detail.response is not None:
        response = detail.response
        lines.append("--- Response ---")
        lines.append(f"{response.http_version} {response.status_code} {response.reason}".rstrip())
        lines += _header_lines(response.headers)
        lines += _header_lines(response.trailers)
        lines.append("")
        lines += _body_lines(response.body, body_format)
    elif detail.request is not None:
        lines.append("--- Response ---")
        lines.append("[no response yet]")

    if detail.websocket is not None:
        lines += _websocket_lines(detail.websocket, body_format)
    if detail.messages is not None:
        lines += _stream_lines(detail.messages, detail.messages_truncated, body_format)
    if detail.dns_request is not None:
        lines += _dns_lines("DNS request", detail.dns_request)
    if detail.dns_response is not None:
        lines += _dns_lines("DNS response", detail.dns_response)
    return "\n".join(lines)


def _option_lines(options: list[OptionDoc], indent: str) -> list[str]:
    lines: list[str] = []
    for option in options:
        names = ", ".join(option.names)
        details: list[str] = []
        if option.choices:
            details.append("choices: " + "|".join(option.choices))
        if option.default is not None:
            details.append(f"default: {option.default}")
        if option.envvar:
            details.append(f"env: {option.envvar}")
        suffix = f"  [{'; '.join(details)}]" if details else ""
        lines.append(f"{indent}{names}  {option.help}{suffix}")
    return lines


def _command_lines(command: CommandDoc) -> list[str]:
    lines = [f"{command.name}  -  {command.summary}", f"  usage: {command.usage}"]
    for argument in command.arguments:
        lines.append(
            f"  argument {argument.name} ({argument.type}"
            f"{'' if argument.required else ', optional'}): {argument.help}"
        )
    lines += _option_lines(command.options, "  ")
    if command.output:
        lines.append(f"  output: {command.output}")
    lines += [f"  example: {example}" for example in command.examples]
    return lines


def render_manifest(manifest: Manifest) -> str:
    lines = [
        f"{manifest.name} {manifest.version}  -  {manifest.summary}",
        f"usage: {manifest.usage}",
        f"output formats: {', '.join(manifest.output_formats)}",
        "",
        "Global options:",
    ]
    lines += _option_lines(manifest.global_options, "  ")
    lines += ["", "Commands:"]
    for command in manifest.commands:
        lines += _command_lines(command)
        lines.append("")
    lines.append("Exit codes:")
    lines += [f"  {code.code}  {code.name}: {code.description}" for code in manifest.exit_codes]
    return "\n".join(lines)


def render_schema(schema: ApiSchema) -> str:
    lines = [f"API v{schema.api_version}"]
    for endpoint in schema.endpoints:
        lines.append(f"{endpoint.method} {endpoint.path}  -  {endpoint.summary}")
        for param in endpoint.parameters:
            details = f"{param.type}, {'required' if param.required else 'optional'}"
            if param.default is not None:
                details += f", default {param.default}"
            if param.choices:
                details += ", choices: " + "|".join(param.choices)
            lines.append(f"  {param.name} ({param.location}; {details}): {param.description}")
    return "\n".join(lines)
