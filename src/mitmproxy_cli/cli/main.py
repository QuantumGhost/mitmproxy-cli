"""Command line interface of mitmproxy-cli."""

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Sequence
import contextlib
from dataclasses import dataclass
from enum import StrEnum
import functools
import os
from pathlib import Path
import sys
import traceback
from typing import Concatenate
from typing import ParamSpec
from typing import TypeVar
from typing import cast

import click

from mitmproxy_cli import __version__
from mitmproxy_cli.addressing import AddressError
from mitmproxy_cli.addressing import ApiAddress
from mitmproxy_cli.addressing import UnixAddress
from mitmproxy_cli.addressing import default_socket_path
from mitmproxy_cli.addressing import parse_address
from mitmproxy_cli.cli.client import DEFAULT_TIMEOUT
from mitmproxy_cli.cli.client import ApiClient
from mitmproxy_cli.cli.errors import CliError
from mitmproxy_cli.cli.errors import ExitCode
from mitmproxy_cli.cli.manifest import PROG_NAME
from mitmproxy_cli.cli.manifest import AgentCommand
from mitmproxy_cli.cli.manifest import build_manifest
from mitmproxy_cli.cli.render import render_flow_detail
from mitmproxy_cli.cli.render import render_flow_list
from mitmproxy_cli.cli.render import render_json
from mitmproxy_cli.cli.render import render_manifest
from mitmproxy_cli.cli.render import render_schema
from mitmproxy_cli.cli.render import render_status
from mitmproxy_cli.models import DEFAULT_LIMIT
from mitmproxy_cli.models import DEFAULT_MAX_BODY_BYTES
from mitmproxy_cli.models import DEFAULT_MAX_MESSAGES
from mitmproxy_cli.models import MAX_LIMIT
from mitmproxy_cli.models import MAX_MAX_BODY_BYTES
from mitmproxy_cli.models import MAX_MAX_MESSAGES
from mitmproxy_cli.models import MAX_WAIT_SECONDS
from mitmproxy_cli.models import ApiModel
from mitmproxy_cli.models import BodyFormat
from mitmproxy_cli.models import BodyWireFormat
from mitmproxy_cli.models import FlowBodyQuery
from mitmproxy_cli.models import FlowDetailQuery
from mitmproxy_cli.models import FlowListQuery
from mitmproxy_cli.models import MessagePart
from mitmproxy_cli.models import SortOrder

P = ParamSpec("P")
M = TypeVar("M", bound=ApiModel)


class OutputFormat(StrEnum):
    JSON = "json"
    TEXT = "text"


@dataclass(frozen=True, slots=True)
class CliContext:
    """What every command needs: where the API is and how to print results."""

    address: ApiAddress
    token: str | None
    output: OutputFormat
    timeout: float


def _choices(values: type[StrEnum]) -> list[str]:
    return [value.value for value in values]


def _resolve_address(socket_path: Path | None, url: str | None) -> ApiAddress:
    if socket_path is not None and url is not None:
        from_environment = click.get_current_context().get_parameter_source("url")
        hint = (
            " (note: --url here comes from the MITMPROXY_CLI_URL environment variable)"
            if from_environment is click.core.ParameterSource.ENVIRONMENT
            else ""
        )
        raise click.UsageError(f"--socket and --url cannot be combined{hint}")
    if socket_path is not None:
        return UnixAddress(socket_path.expanduser())
    if url is not None:
        try:
            address = parse_address(url)
        except AddressError as exc:
            raise click.UsageError(f"invalid --url: {exc}") from exc
        if address is None:
            raise click.UsageError("--url must be an http:// or unix:// address")
        return address
    return UnixAddress(default_socket_path())


def _report_error(exc: CliError, output: OutputFormat) -> None:
    if output is OutputFormat.JSON:
        click.echo(exc.to_output().model_dump_json(), err=True)
    else:
        click.echo(f"{PROG_NAME}: error: {exc.code}: {exc.message}", err=True)


def _handle_errors[**P](
    func: Callable[Concatenate[click.Context, P], None],
) -> Callable[Concatenate[click.Context, P], None]:
    """Report a CliError in the selected output format and exit with its code."""

    @functools.wraps(func)
    def wrapper(ctx: click.Context, *args: P.args, **kwargs: P.kwargs) -> None:
        context = ctx.ensure_object(CliContext)
        try:
            func(ctx, *args, **kwargs)
        except CliError as exc:
            _report_error(exc, context.output)
            ctx.exit(int(exc.exit_code))

    # functools.wraps preserves the signature, but typeshed loses the ParamSpec here.
    return cast(Callable[Concatenate[click.Context, P], None], wrapper)


def _emit[M: ApiModel](context: CliContext, model: M, render_text: Callable[[M], str]) -> None:
    if context.output is OutputFormat.JSON:
        click.echo(render_json(model), nl=False)
    else:
        click.echo(render_text(model))


def _write_bytes(data: bytes, output_file: Path | None) -> None:
    if output_file is not None:
        output_file.write_bytes(data)
        return
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


@click.group(name=PROG_NAME)
@click.version_option(__version__, "-V", "--version", prog_name=PROG_NAME)
@click.option(
    "--socket",
    "socket_path",
    type=click.Path(path_type=Path),
    envvar="MITMPROXY_CLI_SOCKET",
    help="Unix socket of the agent API. Default: $XDG_RUNTIME_DIR/mitmproxy.sock.",
)
@click.option(
    "--url",
    envvar="MITMPROXY_CLI_URL",
    help="HTTP URL of the agent API, e.g. http://localhost:18765. "
    "Cannot be combined with --socket.",
)
@click.option(
    "-o",
    "--output",
    type=click.Choice(_choices(OutputFormat)),
    default=OutputFormat.JSON.value,
    show_default=True,
    envvar="MITMPROXY_CLI_OUTPUT",
    help="Format of the result on stdout: json for machines, text for a quick look.",
)
@click.option(
    "--token",
    envvar="MITMPROXY_CLI_TOKEN",
    help="Token the agent API requires (mitmproxy's agent_api_token option)."
    " Mandatory when the API serves http://, accepted for unix sockets.",
)
@click.option(
    "--timeout",
    type=click.FloatRange(min=0.1),
    default=DEFAULT_TIMEOUT,
    show_default=True,
    envvar="MITMPROXY_CLI_TIMEOUT",
    help="Seconds to wait for the API to answer.",
)
@click.pass_context
def cli(
    ctx: click.Context,
    socket_path: Path | None,
    url: str | None,
    token: str | None,
    output: str,
    timeout: float,
) -> None:
    """Expose mitmproxy's captured flows to AI agents.

    Reads the flows captured by mitmproxy with the mitmproxy-cli addon loaded.
    Results go to stdout as JSON unless --output text is given; diagnostics go
    to stderr.  'mitmproxy-cli commands' prints a machine-readable description
    of every command, 'mitmproxy-cli COMMAND --help' explains one command.
    """
    ctx.obj = CliContext(
        address=_resolve_address(socket_path, url),
        token=token,
        output=OutputFormat(output),
        timeout=timeout,
    )


@cli.command(
    "status",
    cls=AgentCommand,
    help="Show proxy, API and flow store status.",
    output="A JSON object with the API address, the proxy's listen addresses, the number of "
    "stored flows and the filter the mitmproxy UI currently applies. With --output text: "
    "one key: value line per item.",
    examples=("mitmproxy-cli status", "mitmproxy-cli --url http://localhost:18765 status"),
)
@click.pass_context
@_handle_errors
def status(ctx: click.Context) -> None:
    context = ctx.ensure_object(CliContext)
    with ApiClient(context.address, context.token, context.timeout) as client:
        result = client.status()
    _emit(context, result, render_status)


@cli.group("flows")
def flows() -> None:
    """Work with the list of captured flows."""


@flows.command(
    "list",
    cls=AgentCommand,
    help="List captured flows.",
    output="A JSON object with a 'flows' array (one summary per flow: id, type, method, url, "
    "status, sizes, timings, error) plus total, limit, offset, order and filter. With "
    "--output text: an aligned table followed by a '# N of M flows' line.",
    examples=(
        "mitmproxy-cli flows list",
        "mitmproxy-cli flows list --filter '~m POST & ~u example.com' --order desc --limit 20",
        "mitmproxy-cli flows list --filter '~u /api/' --wait 30",
        "mitmproxy-cli --output text flows list",
    ),
)
@click.option(
    "-f",
    "--filter",
    "filter_expr",
    metavar="EXPR",
    help="Only list flows matching this mitmproxy filter expression; combine terms with '&'. "
    "Common terms: ~m METHOD, ~u URL substring, ~c STATUS, ~t CONTENT-TYPE, "
    "~b BODY substring, ~http / ~tcp / ~udp / ~dns for the flow type.",
)
@click.option(
    "-n",
    "--limit",
    type=click.IntRange(1, MAX_LIMIT),
    default=DEFAULT_LIMIT,
    show_default=True,
    help="Maximum number of flows to return.",
)
@click.option(
    "--offset",
    type=click.IntRange(min=0),
    default=0,
    show_default=True,
    help="Skip this many matching flows.",
)
@click.option(
    "--order",
    type=click.Choice(_choices(SortOrder)),
    default=SortOrder.ASC.value,
    show_default=True,
    help="Sort by creation time. Default asc is oldest first, so indexes grow as flows "
    "arrive; use desc when the newest traffic matters.",
)
@click.option(
    "--wait",
    type=click.FloatRange(0.0, MAX_WAIT_SECONDS),
    default=0.0,
    show_default=True,
    help="Wait up to this many seconds for the first matching flow. Exits 0 with an empty "
    "list if none arrives.",
)
@click.pass_context
@_handle_errors
def flows_list(
    ctx: click.Context,
    filter_expr: str | None,
    limit: int,
    offset: int,
    order: str,
    wait: float,
) -> None:
    context = ctx.ensure_object(CliContext)
    query = FlowListQuery(
        filter=filter_expr or None,
        limit=limit,
        offset=offset,
        order=SortOrder(order),
        wait=wait,
    )
    with ApiClient(context.address, context.token, context.timeout) as client:
        result = client.list_flows(query)
    _emit(context, result, render_flow_list)


@cli.group("flow")
def flow() -> None:
    """Work with a single captured flow."""


@flow.command(
    "show",
    cls=AgentCommand,
    help="Show one flow: request, response, connections, timings and messages.",
    output="A JSON object with the full request and response (headers, trailers, body), both "
    "connections, timings, error, and WebSocket or TCP/UDP messages. Bodies are encoded as "
    "described by --body-format and truncated after --max-body-bytes; message lists keep only "
    "the newest --max-messages entries. With --output text: a readable request/response dump "
    "in which binary bodies are replaced by a placeholder.",
    examples=(
        "mitmproxy-cli flow show 5a0c1f7e-3b2d-4c9a-9f0e-2b7c8d1a6e34",
        "mitmproxy-cli flow show 5a0c1f7e-3b2d-4c9a-9f0e-2b7c8d1a6e34 --body-format base64",
        "mitmproxy-cli --output text flow show 5a0c1f7e-3b2d-4c9a-9f0e-2b7c8d1a6e34",
    ),
)
@click.argument("flow_id", metavar="FLOW_ID", help="Id of the flow, as listed by 'flows list'.")
@click.option(
    "--body-format",
    type=click.Choice(_choices(BodyFormat)),
    default=BodyFormat.AUTO.value,
    show_default=True,
    help="How bodies are encoded: auto uses text for text bodies and base64 for binary ones, "
    "text decodes everything as text, base64 and hex encode everything, none omits bodies.",
)
@click.option(
    "--max-body-bytes",
    type=click.IntRange(0, MAX_MAX_BODY_BYTES),
    default=DEFAULT_MAX_BODY_BYTES,
    show_default=True,
    help="Truncate every body value after this many bytes; 'truncated' then says so.",
)
@click.option(
    "--max-messages",
    type=click.IntRange(0, MAX_MAX_MESSAGES),
    default=DEFAULT_MAX_MESSAGES,
    show_default=True,
    help="Keep only the newest WebSocket and TCP/UDP messages; 'messages_truncated' "
    "then says so. 0 returns no messages at all.",
)
@click.pass_context
@_handle_errors
def flow_show(
    ctx: click.Context, flow_id: str, body_format: str, max_body_bytes: int, max_messages: int
) -> None:
    context = ctx.ensure_object(CliContext)
    chosen = BodyFormat(body_format)
    query = FlowDetailQuery(body=chosen, max_body_bytes=max_body_bytes, max_messages=max_messages)
    with ApiClient(context.address, context.token, context.timeout) as client:
        result = client.get_flow(flow_id, query)
    _emit(context, result, lambda model: render_flow_detail(model, chosen))


@flow.command(
    "body",
    cls=AgentCommand,
    help="Write the request or response body of one flow as bytes.",
    output="The body itself, written to stdout exactly as --format describes (not JSON, in "
    "either output mode), or to --output-file. Use 'flow show' for a JSON envelope.",
    examples=(
        "mitmproxy-cli flow body 5a0c1f7e-3b2d-4c9a-9f0e-2b7c8d1a6e34 > response.bin",
        "mitmproxy-cli flow body 5a0c1f7e-3b2d-4c9a-9f0e-2b7c8d1a6e34 --part request --format raw",
        "mitmproxy-cli flow body 5a0c1f7e-3b2d-4c9a-9f0e-2b7c8d1a6e34 --format base64",
    ),
)
@click.argument("flow_id", metavar="FLOW_ID", help="Id of the flow, as listed by 'flows list'.")
@click.option(
    "--part",
    type=click.Choice(_choices(MessagePart)),
    default=MessagePart.RESPONSE.value,
    show_default=True,
    help="Which message of the flow to read.",
)
@click.option(
    "--format",
    "wire_format",
    type=click.Choice(_choices(BodyWireFormat)),
    default=BodyWireFormat.DECODED.value,
    show_default=True,
    help="raw: the bytes as they went over the wire (Content-Encoding intact); decoded: with "
    "Content-Encoding undone; text: decoded to UTF-8; base64 and hex: the decoded bytes "
    "in that encoding.",
)
@click.option(
    "-O",
    "--output-file",
    type=click.Path(dir_okay=False, writable=True, path_type=Path),
    help="Write the body to this file instead of stdout.",
)
@click.pass_context
@_handle_errors
def flow_body(
    ctx: click.Context,
    flow_id: str,
    part: str,
    wire_format: str,
    output_file: Path | None,
) -> None:
    context = ctx.ensure_object(CliContext)
    query = FlowBodyQuery(format=BodyWireFormat(wire_format))
    with ApiClient(context.address, context.token, context.timeout) as client:
        data = client.get_body(flow_id, MessagePart(part), query)
    _write_bytes(data, output_file)


@cli.command(
    "commands",
    cls=AgentCommand,
    help="Print a machine-readable description of this CLI.",
    output="A JSON object with every command (usage, arguments, options with types, defaults "
    "and choices, output, examples), the global options, the environment variables and the "
    "exit codes. With --output text: the same as a readable list. Works without a running "
    "mitmproxy.",
    examples=("mitmproxy-cli commands", "mitmproxy-cli commands --output text"),
)
@click.pass_context
def commands(ctx: click.Context) -> None:
    context = ctx.ensure_object(CliContext)
    _emit(context, build_manifest(cli), render_manifest)


@cli.command(
    "schema",
    cls=AgentCommand,
    help="Print the API's own description of its endpoints.",
    output="A JSON object listing every HTTP endpoint of the agent API with its parameters. "
    "With --output text: the same as a readable list. Only needed to call the API directly; "
    "the CLI commands cover everything it offers.",
    examples=("mitmproxy-cli schema",),
)
@click.pass_context
@_handle_errors
def schema(ctx: click.Context) -> None:
    context = ctx.ensure_object(CliContext)
    with ApiClient(context.address, context.token, context.timeout) as client:
        result = client.schema()
    _emit(context, result, render_schema)


def _silence_stdout() -> None:
    """Point stdout at /dev/null so the interpreter's exit flush stays quiet."""
    with contextlib.suppress(OSError):
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the process exit code."""
    try:
        result = cli.main(
            args=None if argv is None else list(argv),
            prog_name=PROG_NAME,
            standalone_mode=False,
        )
    except click.UsageError as exc:
        exc.show()
        return int(ExitCode.USAGE)
    except click.exceptions.Abort:
        click.echo("Aborted!", err=True)
        return 130
    except BrokenPipeError:
        # The reader went away, e.g. `mitmproxy-cli flows list | head`.
        _silence_stdout()
        return int(ExitCode.INTERNAL_ERROR)
    except Exception as exc:  # a bug in the CLI; agents get a message, not a traceback
        click.echo(f"{PROG_NAME}: internal error: {type(exc).__name__}: {exc}", err=True)
        if os.environ.get("MITMPROXY_CLI_DEBUG"):
            traceback.print_exc()
        return int(ExitCode.INTERNAL_ERROR)
    return result if isinstance(result, int) else int(ExitCode.OK)
