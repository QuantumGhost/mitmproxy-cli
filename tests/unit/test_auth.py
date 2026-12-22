"""Token authentication of the agent API, end to end through the CLI."""

from __future__ import annotations

import io
import json
import sys

import httpx2
import pytest

from mitmproxy_cli.cli.errors import ExitCode
from mitmproxy_cli.cli.main import main
from mitmproxy_cli.endpoints import FLOWS_PATH
from mitmproxy_cli.endpoints import STATUS_PATH
from mitmproxy_cli.endpoints import VERSION_HEADER
from mitmproxy_cli.models import TOKEN_SCHEME
from mitmproxy_cli.models import ErrorCode
from mitmproxy_cli.models import StatusView
from tests.support import ApiHarness
from tests.support import unix_socket_path


def run_cli(*args: str) -> tuple[int, str, str]:
    """Invoke the real CLI entry point with stdout/stderr captured."""
    buffer = io.BytesIO()
    wrapper = io.TextIOWrapper(buffer, encoding="utf-8")
    err = io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = wrapper, err
    try:
        code = main(list(args))
    finally:
        wrapper.flush()
        sys.stdout, sys.stderr = old_out, old_err
    return code, buffer.getvalue().decode("utf-8", "replace"), err.getvalue()


@pytest.fixture
def guarded(api: ApiHarness) -> ApiHarness:
    """The same API, but every request must carry the token."""
    api.context.auth = lambda: "guard-psk"
    return api


def raw(api: ApiHarness) -> httpx2.Client:
    return httpx2.Client(
        transport=httpx2.HTTPTransport(uds=unix_socket_path(api.address)),
        base_url="http://mitmproxy",
        timeout=10,
    )


def test_guarded_api_rejects_unauthenticated_requests(guarded: ApiHarness) -> None:
    with raw(guarded) as client:
        response = client.get(STATUS_PATH)
    assert response.status_code == 401
    assert response.headers["content-type"] == "application/json"
    assert response.headers[VERSION_HEADER] == "1"
    payload = response.json()["error"]
    assert payload["code"] == "unauthorized"
    assert "--token" in payload["message"]
    assert "MITMPROXY_CLI_TOKEN" in payload["message"]
    assert "agent_api_token" in payload["message"]


def test_guarded_api_rejects_wrong_tokens(guarded: ApiHarness) -> None:
    with raw(guarded) as client:
        for headers in (
            {"Authorization": "Bearer mitmproxy-wrong"},
            {"Authorization": f"Bearer {TOKEN_SCHEME}guard-psk-extra"},
            {"Authorization": TOKEN_SCHEME + "guard-psk"},  # missing the Bearer scheme
            {"Authorization": "Basic mitmproxy-guard-psk"},
        ):
            response = client.get(STATUS_PATH, headers=headers)
            assert response.status_code == 401
            assert response.json()["error"]["code"] == "unauthorized"


def test_guarded_api_accepts_the_right_token(guarded: ApiHarness) -> None:
    with raw(guarded) as client:
        response = client.get(
            STATUS_PATH, headers={"Authorization": f"Bearer {TOKEN_SCHEME}guard-psk"}
        )
    assert response.status_code == 200

    # Even unknown paths answer 404 only with a valid token: no endpoint discovery
    # without one.
    with raw(guarded) as client:
        response = client.get(
            "/api/v1/nope", headers={"Authorization": f"Bearer {TOKEN_SCHEME}guard-psk"}
        )
    assert response.status_code == 404


def test_unguarded_api_never_asks_for_a_token(api: ApiHarness) -> None:
    with raw(api) as client:
        for headers in (None, {"Authorization": "Bearer mitmproxy-anything"}):
            response = client.get(STATUS_PATH, headers=headers)
            assert response.status_code == 200


def test_cli_sends_the_token_and_maps_401_to_its_exit_code(guarded: ApiHarness) -> None:
    address = unix_socket_path(guarded.address)

    # Without the token: exit code 8, and the error points at where it comes from.
    code, _, err = run_cli("--socket", address, "status")
    assert code == int(ExitCode.UNAUTHORIZED)
    payload = json.loads(err)["error"]
    assert payload["code"] == "unauthorized"
    assert payload["exit_code"] == int(ExitCode.UNAUTHORIZED)
    assert "MITMPROXY_CLI_TOKEN" in payload["message"]

    # A wrong token fails the same way.
    assert run_cli("--socket", address, "--token", "wrong", "status")[0] == int(
        ExitCode.UNAUTHORIZED
    )

    # The right token works, on every command.
    assert run_cli("--socket", address, "--token", "guard-psk", "status")[0] == 0
    assert run_cli("--socket", address, "--token", "guard-psk", "flows", "list")[0] == 0
    assert run_cli("--socket", address, "--token", "guard-psk", "schema")[0] == 0


def test_cli_token_from_the_environment(
    guarded: ApiHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    address = unix_socket_path(guarded.address)
    monkeypatch.setenv("MITMPROXY_CLI_TOKEN", "guard-psk")
    assert run_cli("--socket", address, "status")[0] == 0


def test_status_reports_store_streamed_bodies(api: ApiHarness) -> None:
    from mitmproxy_cli.cli.client import ApiClient

    with ApiClient(api.address) as client:
        assert client.status().store_streamed_bodies is False
    api.context.store_streamed_bodies = lambda: True
    with ApiClient(api.address) as client:
        assert client.status().store_streamed_bodies is True


def test_text_status_hints_at_unreadable_streamed_bodies(api: ApiHarness) -> None:
    address = unix_socket_path(api.address)
    code, out, _ = run_cli("--socket", address, "--output", "text", "status")
    assert code == 0
    assert "streamed bodies are not stored" in out

    api.context.store_streamed_bodies = lambda: True
    code, out, _ = run_cli("--socket", address, "--output", "text", "status")
    assert "streamed bodies are not stored" not in out


def test_guarded_flows_path_is_protected(guarded: ApiHarness) -> None:
    with raw(guarded) as client:
        response = client.get(FLOWS_PATH)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == ErrorCode.UNAUTHORIZED.value


def test_status_model_round_trips_with_the_new_fields(api: ApiHarness) -> None:
    from mitmproxy_cli.cli.client import ApiClient

    with ApiClient(api.address) as client:
        status = client.status()
    assert StatusView.model_validate_json(status.model_dump_json()) == status
