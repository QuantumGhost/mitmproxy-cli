"""The API's self-description and its error payloads."""

from __future__ import annotations

import pytest

from mitmproxy_cli.api import errors
from mitmproxy_cli.api.schema import build_schema
from mitmproxy_cli.cli.errors import EXIT_CODE_DESCRIPTIONS
from mitmproxy_cli.cli.errors import CliError
from mitmproxy_cli.cli.errors import ExitCode
from mitmproxy_cli.endpoints import API_VERSION
from mitmproxy_cli.endpoints import FLOW_PATH
from mitmproxy_cli.endpoints import FLOWS_PATH
from mitmproxy_cli.endpoints import REQUEST_BODY_PATH
from mitmproxy_cli.endpoints import RESPONSE_BODY_PATH
from mitmproxy_cli.endpoints import SCHEMA_PATH
from mitmproxy_cli.endpoints import STATUS_PATH
from mitmproxy_cli.models import ErrorCode
from mitmproxy_cli.models import FlowBodyQuery
from mitmproxy_cli.models import FlowDetailQuery
from mitmproxy_cli.models import FlowListQuery
from mitmproxy_cli.models import MessagePart


def test_schema_lists_every_endpoint() -> None:
    schema = build_schema()
    assert schema.api_version == API_VERSION
    assert [endpoint.path for endpoint in schema.endpoints] == [
        STATUS_PATH,
        FLOWS_PATH,
        FLOW_PATH,
        REQUEST_BODY_PATH,
        RESPONSE_BODY_PATH,
        SCHEMA_PATH,
    ]
    assert all(endpoint.method == "GET" for endpoint in schema.endpoints)
    assert schema.model_dump_json()


@pytest.mark.parametrize(
    ("path", "model"),
    [
        (FLOWS_PATH, FlowListQuery),
        (FLOW_PATH, FlowDetailQuery),
        (REQUEST_BODY_PATH, FlowBodyQuery),
        (RESPONSE_BODY_PATH, FlowBodyQuery),
    ],
)
def test_schema_documents_exactly_the_accepted_query_parameters(
    path: str, model: type[FlowListQuery] | type[FlowDetailQuery] | type[FlowBodyQuery]
) -> None:
    endpoint = next(e for e in build_schema().endpoints if e.path == path)
    documented = {p.name for p in endpoint.parameters if p.location == "query"}
    assert documented == set(model.model_fields)


def test_api_faults() -> None:
    fault = errors.not_found("abc")
    assert (fault.status, fault.code, fault.flow_id) == (404, ErrorCode.NOT_FOUND, "abc")
    assert fault.to_model().error.message == "no flow with id abc"

    assert errors.no_response("abc").code is ErrorCode.NO_RESPONSE
    assert errors.body_unavailable("abc", MessagePart.REQUEST).code is ErrorCode.BODY_UNAVAILABLE
    assert "request body" in errors.body_unavailable("abc", MessagePart.REQUEST).message
    assert errors.invalid_filter("bad").parameter == "filter"
    assert errors.invalid_parameter("bad", "limit").status == 400
    assert errors.unsupported_flow_type("abc", "tcp").status == 409
    assert errors.flow_store_unavailable().status == 503
    assert errors.no_such_endpoint("POST", "/x").code is ErrorCode.NOT_FOUND
    assert str(fault) == "no flow with id abc"


def test_cli_error_and_exit_codes() -> None:
    error = CliError("boom", ExitCode.CONNECTION, "connection_error")
    assert error.to_output().model_dump() == {
        "error": {"code": "connection_error", "message": "boom", "exit_code": 3}
    }
    assert [code for code, _ in EXIT_CODE_DESCRIPTIONS] == list(ExitCode)
    assert int(ExitCode.OK) == 0
    assert int(ExitCode.USAGE) == 2
    assert int(CliError("x", ExitCode.TIMEOUT, "timeout").to_output().error.exit_code) == 7
