"""A machine-readable description of the API, served at ``/schema``."""

from __future__ import annotations

from mitmproxy_cli.endpoints import API_VERSION
from mitmproxy_cli.endpoints import FLOW_PATH
from mitmproxy_cli.endpoints import FLOWS_PATH
from mitmproxy_cli.endpoints import REQUEST_BODY_PATH
from mitmproxy_cli.endpoints import RESPONSE_BODY_PATH
from mitmproxy_cli.endpoints import SCHEMA_PATH
from mitmproxy_cli.endpoints import STATUS_PATH
from mitmproxy_cli.models import DEFAULT_LIMIT
from mitmproxy_cli.models import DEFAULT_MAX_BODY_BYTES
from mitmproxy_cli.models import DEFAULT_MAX_MESSAGES
from mitmproxy_cli.models import MAX_LIMIT
from mitmproxy_cli.models import MAX_MAX_BODY_BYTES
from mitmproxy_cli.models import MAX_MAX_MESSAGES
from mitmproxy_cli.models import MAX_WAIT_SECONDS
from mitmproxy_cli.models import ApiSchema
from mitmproxy_cli.models import EndpointDoc
from mitmproxy_cli.models import ParameterDoc


def build_schema() -> ApiSchema:
    """Describe every endpoint, its parameters and the errors it can return."""
    return ApiSchema(
        api_version=API_VERSION,
        endpoints=[
            EndpointDoc(
                method="GET",
                path=STATUS_PATH,
                summary="Proxy, API and flow store status.",
                parameters=[],
            ),
            EndpointDoc(
                method="GET",
                path=FLOWS_PATH,
                summary="List captured flows, newest last unless order=desc.",
                parameters=[
                    ParameterDoc(
                        name="filter",
                        location="query",
                        type="string",
                        required=False,
                        description="mitmproxy filter expression, e.g. '~m POST & ~u example.com'.",
                    ),
                    ParameterDoc(
                        name="limit",
                        location="query",
                        type="integer",
                        required=False,
                        default=str(DEFAULT_LIMIT),
                        description=f"Maximum number of flows to return (1-{MAX_LIMIT}).",
                    ),
                    ParameterDoc(
                        name="offset",
                        location="query",
                        type="integer",
                        required=False,
                        default="0",
                        description="Number of matching flows to skip.",
                    ),
                    ParameterDoc(
                        name="order",
                        location="query",
                        type="string",
                        required=False,
                        default="asc",
                        choices=["asc", "desc"],
                        description="Sort by creation time: asc is oldest first.",
                    ),
                    ParameterDoc(
                        name="wait",
                        location="query",
                        type="number",
                        required=False,
                        default="0",
                        description=(
                            f"Seconds to wait for the first matching flow (0-{MAX_WAIT_SECONDS:g})."
                        ),
                    ),
                ],
            ),
            EndpointDoc(
                method="GET",
                path=FLOW_PATH,
                summary="One flow with its request, response and messages.",
                parameters=[
                    ParameterDoc(
                        name="flow_id",
                        location="path",
                        type="string",
                        required=True,
                        description="Flow id as listed by the flows endpoint.",
                    ),
                    ParameterDoc(
                        name="body",
                        location="query",
                        type="string",
                        required=False,
                        default="auto",
                        choices=["auto", "text", "base64", "hex", "none"],
                        description="How message bodies are encoded: auto picks text or base64.",
                    ),
                    ParameterDoc(
                        name="max_messages",
                        location="query",
                        type="integer",
                        required=False,
                        default=str(DEFAULT_MAX_MESSAGES),
                        description=(
                            "Truncate the WebSocket and TCP/UDP message list to the newest"
                            f" entries (0-{MAX_MAX_MESSAGES}); messages_truncated then says so."
                            " 0 returns no messages at all."
                        ),
                    ),
                    ParameterDoc(
                        name="max_body_bytes",
                        location="query",
                        type="integer",
                        required=False,
                        default=str(DEFAULT_MAX_BODY_BYTES),
                        description="Truncate every body value after this many bytes "
                        f"(0-{MAX_MAX_BODY_BYTES}).",
                    ),
                ],
            ),
            EndpointDoc(
                method="GET",
                path=REQUEST_BODY_PATH,
                summary="The request body as bytes.",
                parameters=_body_parameters(),
            ),
            EndpointDoc(
                method="GET",
                path=RESPONSE_BODY_PATH,
                summary="The response body as bytes.",
                parameters=_body_parameters(),
            ),
            EndpointDoc(
                method="GET",
                path=SCHEMA_PATH,
                summary="This description.",
                parameters=[],
            ),
        ],
    )


def _body_parameters() -> list[ParameterDoc]:
    return [
        ParameterDoc(
            name="flow_id",
            location="path",
            type="string",
            required=True,
            description="Flow id as listed by the flows endpoint.",
        ),
        ParameterDoc(
            name="format",
            location="query",
            type="string",
            required=False,
            default="decoded",
            choices=["raw", "decoded", "text", "base64", "hex"],
            description=(
                "raw is the body as it went over the wire (its Content-Encoding is reported in "
                "the X-Body-Content-Encoding header), decoded undoes Content-Encoding, text "
                "decodes it to UTF-8, base64 and hex encode the decoded bytes."
            ),
        ),
    ]
