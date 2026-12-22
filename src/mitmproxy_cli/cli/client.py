"""HTTP client for the agent API.

httpx2 speaks HTTP over Unix sockets natively, which is the default transport.
"""

from __future__ import annotations

from typing import TypeVar

import httpx2
from pydantic import ValidationError

from mitmproxy_cli import __version__
from mitmproxy_cli import endpoints
from mitmproxy_cli.addressing import ApiAddress
from mitmproxy_cli.addressing import HttpAddress
from mitmproxy_cli.addressing import UnixAddress
from mitmproxy_cli.cli.errors import CliError
from mitmproxy_cli.cli.errors import ExitCode
from mitmproxy_cli.models import TOKEN_SCHEME
from mitmproxy_cli.models import ApiError
from mitmproxy_cli.models import ApiModel
from mitmproxy_cli.models import ApiSchema
from mitmproxy_cli.models import ErrorCode
from mitmproxy_cli.models import FlowBodyQuery
from mitmproxy_cli.models import FlowDetail
from mitmproxy_cli.models import FlowDetailQuery
from mitmproxy_cli.models import FlowList
from mitmproxy_cli.models import FlowListQuery
from mitmproxy_cli.models import MessagePart
from mitmproxy_cli.models import StatusView

DEFAULT_TIMEOUT = 30.0
USER_AGENT = f"mitmproxy-cli/{__version__}"

M = TypeVar("M", bound=ApiModel)

_EXIT_CODES: dict[ErrorCode, ExitCode] = {
    ErrorCode.NOT_FOUND: ExitCode.NOT_FOUND,
    ErrorCode.UNAUTHORIZED: ExitCode.UNAUTHORIZED,
    ErrorCode.NO_RESPONSE: ExitCode.NOT_FOUND,
    ErrorCode.BODY_UNAVAILABLE: ExitCode.NOT_FOUND,
    ErrorCode.INVALID_FILTER: ExitCode.INVALID_REQUEST,
    ErrorCode.INVALID_PARAMETER: ExitCode.INVALID_REQUEST,
}


class ApiClient:
    """Talks to one agent API endpoint; use it as a context manager."""

    def __init__(
        self, address: ApiAddress, token: str | None = None, timeout: float = DEFAULT_TIMEOUT
    ) -> None:
        self._timeout = timeout
        headers = {"User-Agent": USER_AGENT}
        if token is not None:
            headers["Authorization"] = f"Bearer {TOKEN_SCHEME}{token}"
        if isinstance(address, UnixAddress):
            # The host part is ignored for Unix sockets but has to be a valid URL.
            self._client = httpx2.Client(
                transport=httpx2.HTTPTransport(uds=str(address.path)),
                base_url="http://mitmproxy",
                timeout=timeout,
                headers=headers,
            )
        elif isinstance(address, HttpAddress):
            self._client = httpx2.Client(
                base_url=str(address),
                timeout=timeout,
                headers=headers,
            )
        else:  # pragma: no cover - ApiAddress has no other members
            raise TypeError(f"unsupported address: {address!r}")
        self._description = str(address)

    def __enter__(self) -> ApiClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._client.close()

    def status(self) -> StatusView:
        return self._model(endpoints.STATUS_PATH, StatusView)

    def list_flows(self, query: FlowListQuery) -> FlowList:
        # The server may hold the request back for `wait` seconds before answering.
        return self._model(endpoints.FLOWS_PATH, FlowList, query, read_timeout=query.wait)

    def get_flow(self, flow_id: str, query: FlowDetailQuery) -> FlowDetail:
        return self._model(endpoints.flow_path(flow_id), FlowDetail, query)

    def get_body(self, flow_id: str, part: MessagePart, query: FlowBodyQuery) -> bytes:
        path = (
            endpoints.request_body_path(flow_id)
            if part is MessagePart.REQUEST
            else endpoints.response_body_path(flow_id)
        )
        return self._get(path, query).content

    def schema(self) -> ApiSchema:
        return self._model(endpoints.SCHEMA_PATH, ApiSchema)

    def _model(
        self,
        path: str,
        model: type[M],
        query: ApiModel | None = None,
        *,
        response: httpx2.Response | None = None,
        read_timeout: float = 0.0,
    ) -> M:
        if response is None:
            response = self._get(path, query, read_timeout=read_timeout)
        try:
            return model.model_validate_json(response.content)
        except ValidationError as exc:
            raise self._unexpected(f"unexpected response body: {exc}") from exc

    def _get(
        self, path: str, query: ApiModel | None = None, *, read_timeout: float = 0.0
    ) -> httpx2.Response:
        params = (
            list(query.model_dump(mode="json", exclude_defaults=True).items())
            if query is not None
            else None
        )
        timeout = httpx2.Timeout(self._timeout, read=self._timeout + read_timeout)
        try:
            response = self._client.get(path, params=params, timeout=timeout)
        except httpx2.TimeoutException as exc:
            raise CliError(
                f"the agent API at {self._description} did not answer within "
                f"{timeout.read:g} seconds",
                ExitCode.TIMEOUT,
                "timeout",
            ) from exc
        except httpx2.HTTPError as exc:
            raise CliError(
                f"cannot reach the agent API at {self._description}: {exc}. "
                "Is mitmproxy running with the mitmproxy-cli addon loaded?",
                ExitCode.CONNECTION,
                "connection_error",
            ) from exc
        self._check(response)
        return response

    def _check(self, response: httpx2.Response) -> None:
        version = response.headers.get(endpoints.VERSION_HEADER)
        if version != endpoints.API_VERSION:
            raise self._unexpected(
                f"unsupported API version {version!r}, this CLI speaks version "
                f"{endpoints.API_VERSION}"
            )
        if response.is_success:
            return
        try:
            error = ApiError.model_validate_json(response.content).error
        except ValidationError:
            raise self._unexpected(f"HTTP {response.status_code} with an unexpected body") from None
        raise CliError(
            error.message,
            _EXIT_CODES.get(error.code, ExitCode.API_ERROR),
            error.code.value,
        )

    def _unexpected(self, detail: str) -> CliError:
        return CliError(
            f"the agent API at {self._description} answered unexpectedly: {detail}",
            ExitCode.API_ERROR,
            "api_error",
        )
