"""The command line interface, driven end to end against a live API."""

from __future__ import annotations

import json
from pathlib import Path

import httpx2
from mitmproxy import http
from mitmproxy.test import tflow
import pytest

from mitmproxy_cli import __version__
from mitmproxy_cli.cli.errors import ExitCode
from mitmproxy_cli.cli.main import main
from mitmproxy_cli.models import FlowDetail
from tests.support import ApiHarness
from tests.support import unix_socket_path

PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4


@pytest.fixture
def three_flows(api: ApiHarness) -> ApiHarness:
    api.source.flows.extend(
        [
            tflow.tflow(resp=http.Response.make(200, b"first")),
            tflow.tflow(
                req=http.Request.make("POST", "http://example.com/api", content=b'{"a": 1}'),
                resp=http.Response.make(201, b"created"),
            ),
            tflow.tflow(resp=http.Response.make(200, PNG, {"Content-Type": "image/png"})),
        ]
    )
    for index, f in enumerate(api.source.flows):  # deterministic listing order
        f.timestamp_created = 1000.0 + index
    return api


def socket_args(api: ApiHarness) -> list[str]:
    return ["--socket", unix_socket_path(api.address)]


def run(args: list[str]) -> tuple[int, str, str]:
    """Invoke the CLI like a subprocess would, capturing stdout and stderr.

    stdout is a real TextIOWrapper over a BytesIO so binary output works too.
    """
    import io
    import sys

    buffer = io.BytesIO()
    out_wrapper = io.TextIOWrapper(buffer, encoding="utf-8")
    err = io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out_wrapper, err
    try:
        code = main(args)
    finally:
        out_wrapper.flush()
        sys.stdout, sys.stderr = old_out, old_err
    # surrogateescape keeps binary output intact for the tests that check bytes.
    return code, buffer.getvalue().decode("utf-8", "surrogateescape"), err.getvalue()


def run_flow(*args: str) -> FlowDetail:
    """Run `flow show` and parse its JSON output as the API model."""
    code, out, err = run(list(args))
    assert code == 0, err
    return FlowDetail.model_validate_json(out)


def test_help_and_version() -> None:
    for args in (["--help"], ["flows", "--help"], ["flow", "show", "--help"], ["--version"]):
        code, out, _ = run(args)
        assert code == 0, args
        assert out
    code, out, _ = run(["--version"])
    assert __version__ in out


def test_commands_describe_the_cli() -> None:
    code, out, err = run(["commands"])
    assert code == 0
    manifest = json.loads(out)
    assert manifest["name"] == "mitmproxy-cli"
    assert {"status", "flows list", "flow show", "flow body", "commands", "schema"} == {
        c["name"] for c in manifest["commands"]
    }
    assert err == ""


def test_commands_text_output() -> None:
    code, out, _ = run(["--output", "text", "commands"])
    assert code == 0
    assert "usage: mitmproxy-cli" in out
    assert "Exit codes:" in out


def test_status(api: ApiHarness) -> None:
    code, out, err = run([*socket_args(api), "status"])
    assert code == 0
    payload = json.loads(out)
    assert payload["api"]["transport"] == "unix"
    assert payload["api"]["path"] == unix_socket_path(api.address)
    assert payload["flow_count"] == 0
    assert err == ""

    code, out, _ = run([*socket_args(api), "--output", "text", "status"])
    assert code == 0
    assert "Flows:  0" in out


def test_flows_list_json_and_text(three_flows: ApiHarness) -> None:
    code, out, err = run([*socket_args(three_flows), "flows", "list"])
    assert code == 0
    payload = json.loads(out)
    assert payload["total"] == 3
    assert [f["request"]["method"] for f in payload["flows"]] == ["GET", "POST", "GET"]
    assert err == ""

    code, out, _ = run([*socket_args(three_flows), "--output", "text", "flows", "list"])
    assert code == 0
    assert "# 3 of 3 flows" in out


def test_flows_list_options(three_flows: ApiHarness) -> None:
    api = three_flows
    code, out, _ = run(
        [
            *socket_args(api),
            "flows",
            "list",
            "--filter",
            "~m POST",
            "--order",
            "desc",
            "--limit",
            "1",
        ]
    )
    payload = json.loads(out)
    assert code == 0
    assert payload["total"] == 1
    assert payload["flows"][0]["request"]["method"] == "POST"
    assert payload["order"] == "desc"

    code, out, _ = run([*socket_args(api), "flows", "list", "--offset", "2"])
    payload = json.loads(out)
    assert [f["request"]["method"] for f in payload["flows"]] == ["GET"]


def test_flow_show_json_and_text(three_flows: ApiHarness) -> None:
    api = three_flows
    flow_id = api.source.flows[1].id

    code, out, err = run([*socket_args(api), "flow", "show", flow_id])
    assert code == 0
    payload = json.loads(out)
    assert payload["id"] == flow_id
    assert payload["request"]["body"]["value"] == '{"a": 1}'
    assert payload["response"]["body"]["value"] == "created"
    assert err == ""

    code, out, _ = run([*socket_args(api), "--output", "text", "flow", "show", flow_id])
    assert code == 0
    assert "POST /api HTTP/1.1" in out
    assert '{"a": 1}' in out


def test_flow_show_body_formats(three_flows: ApiHarness) -> None:
    api = three_flows
    binary_id = api.source.flows[2].id

    code, out, _ = run([*socket_args(api), "flow", "show", binary_id])
    payload = json.loads(out)
    assert code == 0
    assert payload["response"]["body"]["encoding"] == "base64"

    code, out, _ = run([*socket_args(api), "--output", "text", "flow", "show", binary_id])
    assert "binary body" in out

    code, out, _ = run(
        [*socket_args(api), "--output", "text", "flow", "show", binary_id, "--body-format", "none"]
    )
    assert "[body omitted:" in out


def test_flow_body_to_stdout_and_file(three_flows: ApiHarness, tmp_path: Path) -> None:
    api = three_flows
    flow_id = api.source.flows[2].id

    code, out, err = run([*socket_args(api), "flow", "body", flow_id])
    assert code == 0
    # surrogateescape round-trips the raw bytes through the text capture.
    assert out.encode("utf-8", "surrogateescape") == PNG
    assert err == ""

    target = tmp_path / "body.bin"
    code, _, _ = run([*socket_args(api), "flow", "body", flow_id, "-O", str(target)])
    assert code == 0
    assert target.read_bytes() == PNG

    request_id = api.source.flows[1].id  # the POST flow
    code, out, _ = run(
        [*socket_args(api), "flow", "body", request_id, "--part", "request", "--format", "raw"]
    )
    assert code == 0
    assert out == '{"a": 1}'

    code, out, _ = run([*socket_args(api), "flow", "body", flow_id, "--format", "hex"])
    assert out == PNG.hex()


def test_schema(api: ApiHarness) -> None:
    code, out, err = run([*socket_args(api), "schema"])
    assert code == 0
    payload = json.loads(out)
    assert payload["api_version"] == "1"
    assert len(payload["endpoints"]) == 6
    assert err == ""


def test_url_option_selects_the_transport(api: ApiHarness) -> None:
    from mitmproxy_cli.addressing import UnixAddress

    assert isinstance(api.address, UnixAddress)
    code, out, _ = run(["--url", f"unix://{unix_socket_path(api.address)}", "status"])
    assert code == 0
    assert json.loads(out)["api"]["path"] == unix_socket_path(api.address)


def test_invalid_url_option() -> None:
    code, _, err = run(["--url", "ftp://x", "status"])
    assert code == int(ExitCode.USAGE)
    assert "invalid --url" in err

    for url in ("http://localhost:not-a-port", "off"):
        code, _, err = run(["--url", url, "status"])
        assert code == int(ExitCode.USAGE)
        assert err


def test_socket_and_url_cannot_be_combined(api: ApiHarness) -> None:
    code, _, err = run(
        ["--url", f"unix://{unix_socket_path(api.address)}", "--socket", "/tmp/x", "status"]
    )
    assert code == int(ExitCode.USAGE)
    assert "cannot be combined" in err
    assert "MITMPROXY_CLI_URL" not in err


def test_socket_and_url_conflict_names_the_environment_variable(
    api: ApiHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MITMPROXY_CLI_URL", f"unix://{unix_socket_path(api.address)}")
    code, _, err = run(["--socket", "/tmp/x", "status"])
    assert code == int(ExitCode.USAGE)
    assert "cannot be combined" in err
    assert "MITMPROXY_CLI_URL" in err


def test_flow_show_truncates_message_lists(api: ApiHarness) -> None:
    from mitmproxy.test import tflow as tflow_factory

    api.source.flows.append(tflow_factory.tflow(resp=True, ws=True))
    flow_id = api.source.flows[0].id

    truncated = run_flow(*socket_args(api), "flow", "show", flow_id, "--max-messages", "1")
    assert truncated.websocket is not None
    assert truncated.websocket.message_count == 3
    assert truncated.websocket.messages_truncated is True
    assert [message.index for message in truncated.websocket.messages] == [2]

    full = run_flow(*socket_args(api), "flow", "show", flow_id)
    assert full.websocket is not None
    assert len(full.websocket.messages) == 3
    assert not full.websocket.messages_truncated

    code, _, _ = run([*socket_args(api), "flow", "show", flow_id, "--max-messages", "-1"])
    assert code == int(ExitCode.USAGE)


def test_missing_flow_exits_not_found(api: ApiHarness) -> None:
    for args in (
        ["flow", "show", "missing"],
        ["flow", "body", "missing"],
    ):
        code, _, err = run([*socket_args(api), *args])
        assert code == int(ExitCode.NOT_FOUND), args
        payload = json.loads(err)
        assert payload["error"]["code"] == "not_found"
        assert payload["error"]["exit_code"] == int(ExitCode.NOT_FOUND)


def test_missing_flow_in_text_mode(api: ApiHarness) -> None:
    code, _, err = run([*socket_args(api), "--output", "text", "flow", "show", "missing"])
    assert code == int(ExitCode.NOT_FOUND)
    assert "not_found: no flow with id missing" in err


def test_invalid_filter_from_the_server(api: ApiHarness) -> None:
    code, _, err = run([*socket_args(api), "flows", "list", "--filter", "~m"])
    assert code == int(ExitCode.INVALID_REQUEST)
    assert json.loads(err)["error"]["code"] == "invalid_filter"


def test_unreachable_socket_exits_connection_error() -> None:
    code, _, err = run(["--socket", "/nonexistent/mitmproxy.sock", "status"])
    assert code == int(ExitCode.CONNECTION)
    payload = json.loads(err)
    assert payload["error"]["code"] == "connection_error"
    assert "Is mitmproxy running" in payload["error"]["message"]


def test_usage_errors() -> None:
    cases: list[list[str]] = [
        [],
        ["bogus"],
        ["flows"],
        ["flow", "show"],
        ["flows", "list", "--limit", "0"],
        ["flows", "list", "--limit", "abc"],
        ["flows", "list", "--order", "sideways"],
        ["flows", "list", "--wait", "-1"],
        ["flow", "body", "x", "--part", "header"],
        ["flow", "body", "x", "--format", "mime"],
        ["--timeout", "0"],
        ["-o", "xml", "status"],
    ]
    for args in cases:
        code, _, err = run(args)
        assert code == int(ExitCode.USAGE), args
        assert err


def test_timeout_is_reported(tmp_path: Path) -> None:
    import socket
    import threading

    # A socket that accepts connections but never answers.
    path = tmp_path / "black-hole.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)

    def hold() -> None:
        try:
            conn, _ = listener.accept()
            threading.Event().wait(5)
            conn.close()
        except OSError:
            pass

    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    try:
        code, _, err = run(["--socket", str(path), "--timeout", "0.2", "status"])
    finally:
        listener.close()
    assert code == int(ExitCode.TIMEOUT)
    payload = json.loads(err)
    assert payload["error"]["code"] == "timeout"


def test_environment_variables_override_defaults(api: ApiHarness) -> None:
    import os

    old: dict[str, str] = {}
    wanted = {
        "MITMPROXY_CLI_SOCKET": unix_socket_path(api.address),
        "MITMPROXY_CLI_OUTPUT": "text",
    }
    for key, value in wanted.items():
        old[key] = os.environ.get(key, "")
        os.environ[key] = value
    try:
        code, out, _ = run(["status"])
    finally:
        for key, value in old.items():
            if value:
                os.environ[key] = value
            else:
                os.environ.pop(key, None)
    assert code == 0
    assert "Flows:" in out


def test_unexpected_api_responses_are_reported(api: ApiHarness) -> None:
    from mitmproxy_cli.cli.client import ApiClient
    from mitmproxy_cli.cli.errors import CliError
    from mitmproxy_cli.endpoints import VERSION_HEADER
    from mitmproxy_cli.models import StatusView

    with ApiClient(api.address) as client:
        no_version = httpx2.Response(200, json={"ok": True})
        with pytest.raises(CliError, match="unsupported API version"):
            client._check(no_version)

        error_body = httpx2.Response(
            500, headers={VERSION_HEADER: "1"}, content=b"<html>oops</html>"
        )
        with pytest.raises(CliError, match="unexpected body"):
            client._check(error_body)

        wrong_schema = httpx2.Response(200, headers={VERSION_HEADER: "1"}, json={"nonsense": True})
        with pytest.raises(CliError, match="unexpected response body"):
            client._model("/api/v1/status", StatusView, response=wrong_schema)


def test_internal_error_is_reported_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mitmproxy_cli.cli import main as main_module

    def explode(socket_path: object, url: object) -> None:
        raise ValueError("boom")

    monkeypatch.setattr(main_module, "_resolve_address", explode)
    code, _, err = run(["status"])
    assert code == int(ExitCode.INTERNAL_ERROR)
    assert "internal error: ValueError: boom" in err
    assert "Traceback" not in err


def test_debug_env_var_prints_the_traceback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mitmproxy_cli.cli import main as main_module

    def explode(socket_path: object, url: object) -> None:
        raise ValueError("boom")

    monkeypatch.setattr(main_module, "_resolve_address", explode)
    monkeypatch.setenv("MITMPROXY_CLI_DEBUG", "1")
    code, _, err = run(["status"])
    assert code == int(ExitCode.INTERNAL_ERROR)
    assert "Traceback" in err


def test_broken_pipe_is_quiet(monkeypatch: pytest.MonkeyPatch) -> None:
    import click

    def broken_echo(*args: object, **kwargs: object) -> None:
        raise BrokenPipeError()

    monkeypatch.setattr(click, "echo", broken_echo)
    code, _, err = run(["commands"])
    assert code == int(ExitCode.INTERNAL_ERROR)
    assert err == ""
