"""Failures that the API reports to clients as structured JSON."""

from __future__ import annotations

from mitmproxy_cli.models import ApiError
from mitmproxy_cli.models import ErrorBody
from mitmproxy_cli.models import ErrorCode
from mitmproxy_cli.models import MessagePart


class ApiFault(Exception):
    """A failed API call; ``status`` is the HTTP status code to answer with."""

    def __init__(
        self,
        status: int,
        code: ErrorCode,
        message: str,
        *,
        flow_id: str | None = None,
        parameter: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.flow_id = flow_id
        self.parameter = parameter

    def to_model(self) -> ApiError:
        return ApiError(
            error=ErrorBody(
                code=self.code,
                message=self.message,
                flow_id=self.flow_id,
                parameter=self.parameter,
            )
        )


def not_found(flow_id: str) -> ApiFault:
    return ApiFault(404, ErrorCode.NOT_FOUND, f"no flow with id {flow_id}", flow_id=flow_id)


def no_response(flow_id: str) -> ApiFault:
    return ApiFault(404, ErrorCode.NO_RESPONSE, f"flow {flow_id} has no response", flow_id=flow_id)


def body_unavailable(flow_id: str, part: MessagePart) -> ApiFault:
    return ApiFault(
        404,
        ErrorCode.BODY_UNAVAILABLE,
        f"the {part.value} body of flow {flow_id} is not available: "
        "mitmproxy holds no body bytes, for example because the message was streamed",
        flow_id=flow_id,
    )


def invalid_filter(message: str) -> ApiFault:
    return ApiFault(400, ErrorCode.INVALID_FILTER, message, parameter="filter")


def invalid_parameter(message: str, parameter: str | None = None) -> ApiFault:
    return ApiFault(400, ErrorCode.INVALID_PARAMETER, message, parameter=parameter)


def unsupported_flow_type(flow_id: str, flow_type: str) -> ApiFault:
    return ApiFault(
        409,
        ErrorCode.UNSUPPORTED_FLOW_TYPE,
        f"flow {flow_id} is of type {flow_type}; only http flows have request and response bodies",
        flow_id=flow_id,
    )


def unauthorized(hint: str) -> ApiFault:
    return ApiFault(401, ErrorCode.UNAUTHORIZED, hint)


def flow_store_unavailable() -> ApiFault:
    return ApiFault(
        503,
        ErrorCode.FLOW_STORE_UNAVAILABLE,
        "mitmproxy has no flow store in this process",
    )


def no_such_endpoint(method: str, path: str) -> ApiFault:
    return ApiFault(404, ErrorCode.NOT_FOUND, f"no such endpoint: {method} {path}")
