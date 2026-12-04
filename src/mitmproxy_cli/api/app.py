"""The aiohttp application that serves the agent API.

Handlers run in mitmproxy's own event loop, so they read flows directly from
the flow store without any locking.  They must never block.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from dataclasses import field
import hmac
import logging
import os
import time

from aiohttp import web
from aiohttp.typedefs import Handler
from mitmproxy import flow
from mitmproxy import flowfilter
from mitmproxy import http
import mitmproxy.version
from pydantic import ValidationError

from mitmproxy_cli import __version__
from mitmproxy_cli.addressing import ApiAddress
from mitmproxy_cli.addressing import HttpAddress
from mitmproxy_cli.addressing import UnixAddress
from mitmproxy_cli.api import errors
from mitmproxy_cli.api.bodies import render_message_body
from mitmproxy_cli.api.flows import detail
from mitmproxy_cli.api.flows import summarize
from mitmproxy_cli.api.schema import build_schema
from mitmproxy_cli.api.store import FlowSource
from mitmproxy_cli.endpoints import API_VERSION
from mitmproxy_cli.endpoints import FLOW_PATH
from mitmproxy_cli.endpoints import FLOWS_PATH
from mitmproxy_cli.endpoints import REQUEST_BODY_PATH
from mitmproxy_cli.endpoints import RESPONSE_BODY_PATH
from mitmproxy_cli.endpoints import SCHEMA_PATH
from mitmproxy_cli.endpoints import STATUS_PATH
from mitmproxy_cli.endpoints import VERSION_HEADER
from mitmproxy_cli.models import TOKEN_SCHEME
from mitmproxy_cli.models import ApiAddressView
from mitmproxy_cli.models import ApiError
from mitmproxy_cli.models import ApiModel
from mitmproxy_cli.models import ErrorBody
from mitmproxy_cli.models import ErrorCode
from mitmproxy_cli.models import FlowBodyQuery
from mitmproxy_cli.models import FlowDetailQuery
from mitmproxy_cli.models import FlowList
from mitmproxy_cli.models import FlowListQuery
from mitmproxy_cli.models import MessagePart
from mitmproxy_cli.models import ProxyServerView
from mitmproxy_cli.models import SortOrder
from mitmproxy_cli.models import StatusView

logger = logging.getLogger(__name__)

_POLL_MIN_INTERVAL = 0.05
_POLL_MAX_INTERVAL = 0.5


TOKEN_HINT = (
    "this agent API requires a token: pass it to the CLI with --token or the"
    " MITMPROXY_CLI_TOKEN environment variable; the token is set (and, when it was"
    " not configured, randomly generated and logged) via mitmproxy's"
    " agent_api_token option at startup"
)


@dataclass(slots=True)
class ApiContext:
    """What the handlers need from the surrounding mitmproxy process."""

    flows: Callable[[], FlowSource | None]
    proxy_servers: Callable[[], list[ProxyServerView]]
    view_filter: Callable[[], str | None]
    store_streamed_bodies: Callable[[], bool]
    """mitmproxy's store_streamed_bodies option, reported in status."""
    auth: Callable[[], str | None]
    """The expected PSK, or None when the API accepts unauthenticated requests."""
    started_at: float = field(default_factory=time.time)
    address: ApiAddress | None = None
    """The address in use; set by the addon once the server is bound."""


def _json_response(model: ApiModel, status: int = 200) -> web.Response:
    return web.Response(
        body=model.model_dump_json().encode("utf-8"),
        status=status,
        content_type="application/json",
    )


def _validation_error(exc: ValidationError) -> ApiError:
    problems: list[str] = []
    parameter: str | None = None
    for error in exc.errors(include_url=False):
        location = ".".join(str(part) for part in error["loc"])
        if parameter is None and error["loc"]:
            parameter = str(error["loc"][0])
        problems.append(f"{location or 'query'}: {error['msg']}")
    return ApiError(
        error=ErrorBody(
            code=ErrorCode.INVALID_PARAMETER,
            message="; ".join(problems),
            parameter=parameter,
        )
    )


def authorized(request: web.Request, psk: str | None) -> bool:
    """Whether the request carries the right bearer token; True without a PSK."""
    if psk is None:
        return True
    header = request.headers.get("Authorization", "")
    expected = f"Bearer {TOKEN_SCHEME}{psk}"
    # Constant-time comparison: the token is a shared secret.
    return hmac.compare_digest(header.encode("utf-8"), expected.encode("utf-8"))


@web.middleware
async def error_middleware(request: web.Request, handler: Handler) -> web.StreamResponse:
    """Answer every failure as JSON and stamp the API version on every response."""
    try:
        if not authorized(request, request.app[CONTEXT_KEY].auth()):
            raise errors.unauthorized(TOKEN_HINT)
        response = await handler(request)
    except errors.ApiFault as fault:
        response = _json_response(fault.to_model(), fault.status)
    except ValidationError as exc:
        response = _json_response(_validation_error(exc), 400)
    except Exception:
        logger.exception("agent API: unhandled error for %s %s", request.method, request.path)
        response = _json_response(
            ApiError(
                error=ErrorBody(code=ErrorCode.INTERNAL_ERROR, message="internal server error")
            ),
            500,
        )
    response.headers[VERSION_HEADER] = API_VERSION
    return response


def _address_view(address: ApiAddress | None) -> ApiAddressView | None:
    if isinstance(address, UnixAddress):
        return ApiAddressView(transport="unix", path=str(address.path), host=None, port=None)
    if isinstance(address, HttpAddress):
        return ApiAddressView(transport="http", path=None, host=address.host, port=address.port)
    return None


async def _wait_for_matches(
    source: FlowSource, matches: flowfilter.TFilter, wait: float
) -> list[flow.Flow]:
    """Flows matching the filter, waiting up to ``wait`` seconds for the first one."""
    # Polling runs on mitmproxy's shared event loop, so it backs off while nothing
    # arrives: 50ms at first, doubling up to 500ms. With no traffic, the loop spends
    # almost all of the wait asleep instead of re-scanning the flow store.
    interval = _POLL_MIN_INTERVAL
    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait
    while True:
        flows = [f for f in source.all() if matches(f)]
        remaining = deadline - loop.time()
        if flows or remaining <= 0:
            return flows
        await asyncio.sleep(min(interval, remaining))
        interval = min(interval * 2, _POLL_MAX_INTERVAL)


class Handlers:
    """The request handlers, bound to one :class:`ApiContext`."""

    def __init__(self, context: ApiContext) -> None:
        self._context = context

    def _source(self) -> FlowSource:
        source = self._context.flows()
        if source is None:
            raise errors.flow_store_unavailable()
        return source

    def _flow(self, flow_id: str) -> flow.Flow:
        found = self._source().get(flow_id)
        if found is None:
            raise errors.not_found(flow_id)
        return found

    async def status(self, request: web.Request) -> web.Response:
        source = self._context.flows()
        return _json_response(
            StatusView(
                api_version=API_VERSION,
                addon_version=__version__,
                mitmproxy_version=mitmproxy.version.VERSION,
                pid=os.getpid(),
                started_at=self._context.started_at,
                api=_address_view(self._context.address),
                proxy=self._context.proxy_servers(),
                flow_count=source.count() if source is not None else None,
                view_filter=self._context.view_filter(),
                store_streamed_bodies=self._context.store_streamed_bodies(),
            )
        )

    async def list_flows(self, request: web.Request) -> web.Response:
        query = FlowListQuery.model_validate(request.query)
        source = self._source()
        try:
            matches = flowfilter.parse(query.filter) if query.filter else flowfilter.match_all
        except ValueError as exc:
            raise errors.invalid_filter(str(exc)) from exc

        flows = await _wait_for_matches(source, matches, query.wait)
        flows.sort(key=lambda f: f.timestamp_created, reverse=query.order is SortOrder.DESC)
        page = flows[query.offset : query.offset + query.limit]
        return _json_response(
            FlowList(
                flows=[summarize(f) for f in page],
                total=len(flows),
                limit=query.limit,
                offset=query.offset,
                order=query.order,
                filter=query.filter,
            )
        )

    async def get_flow(self, request: web.Request) -> web.Response:
        query = FlowDetailQuery.model_validate(request.query)
        found = self._flow(request.match_info["flow_id"])
        return _json_response(detail(found, query.body, query.max_body_bytes, query.max_messages))

    async def request_body(self, request: web.Request) -> web.Response:
        return self._body(request, MessagePart.REQUEST)

    async def response_body(self, request: web.Request) -> web.Response:
        return self._body(request, MessagePart.RESPONSE)

    def _body(self, request: web.Request, part: MessagePart) -> web.Response:
        query = FlowBodyQuery.model_validate(request.query)
        flow_id = request.match_info["flow_id"]
        found = self._flow(flow_id)
        if not isinstance(found, http.HTTPFlow):
            raise errors.unsupported_flow_type(flow_id, found.type)
        message = found.request if part is MessagePart.REQUEST else found.response
        if message is None:
            raise errors.no_response(flow_id)
        wire = render_message_body(message, query.format)
        if wire is None:
            raise errors.body_unavailable(flow_id, part)
        # The bytes are exactly what the format promises, so the original
        # Content-Encoding is reported instead of being applied by the server.
        headers = [
            ("Content-Type", wire.content_type),
            ("X-Body-Format", query.format.value),
            ("X-Body-Size", str(len(wire.data))),
        ]
        if wire.content_encoding is not None:
            headers.append(("X-Body-Content-Encoding", wire.content_encoding))
        return web.Response(body=wire.data, headers=headers)

    async def schema(self, request: web.Request) -> web.Response:
        return _json_response(build_schema())

    async def not_found(self, request: web.Request) -> web.Response:
        raise errors.no_such_endpoint(request.method, request.path)


CONTEXT_KEY = web.AppKey[ApiContext]("mitmproxy_cli.context")


def create_app(context: ApiContext) -> web.Application:
    """Build the aiohttp application; ``context`` supplies the live mitmproxy state."""
    handlers = Handlers(context)
    app = web.Application(middlewares=[error_middleware])
    app[CONTEXT_KEY] = context
    app.router.add_get(STATUS_PATH, handlers.status)
    app.router.add_get(FLOWS_PATH, handlers.list_flows)
    app.router.add_get(FLOW_PATH, handlers.get_flow)
    app.router.add_get(REQUEST_BODY_PATH, handlers.request_body)
    app.router.add_get(RESPONSE_BODY_PATH, handlers.response_body)
    app.router.add_get(SCHEMA_PATH, handlers.schema)
    app.router.add_route("*", "/{tail:.*}", handlers.not_found)
    return app
