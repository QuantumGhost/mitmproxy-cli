"""Closing the remaining coverage gaps with focused unit tests."""

from __future__ import annotations

from pathlib import Path
import socket

from aiohttp import web
from click.exceptions import Abort
import pytest

import mitmproxy_cli.addon as addon_module
from mitmproxy_cli.addressing import HttpAddress
from mitmproxy_cli.addressing import UnixAddress
from mitmproxy_cli.api.app import _address_view
from mitmproxy_cli.api.server import ApiServer
from mitmproxy_cli.api.server import ApiServerError
from mitmproxy_cli.cli.main import main
from mitmproxy_cli.cli.render import _command_lines
from mitmproxy_cli.cli.render import render_flow_list
from mitmproxy_cli.models import FlowList
from mitmproxy_cli.models import SortOrder


def test_main_module_is_importable_without_side_effects() -> None:
    """`python -m mitmproxy_cli.cli` is the same CLI; importing must not run it."""
    import mitmproxy_cli.cli.__main__ as main_module

    assert hasattr(main_module, "main")


def test_addon_module_exports_a_ready_instance_list() -> None:
    """The -s addon script: mitmproxy imports this module and uses `addons`."""
    from mitmproxy_cli.api.addon import AgentApiAddon

    assert len(addon_module.addons) == 1
    assert isinstance(addon_module.addons[0], AgentApiAddon)


def test_address_view_covers_none_and_both_transports() -> None:
    assert _address_view(None) is None
    assert _address_view(UnixAddress(Path("/tmp/x.sock"))) is not None
    assert _address_view(HttpAddress("localhost", 18765)) is not None


def _empty_app() -> web.Application:
    return web.Application()


def test_bind_unix_reports_an_uninspectable_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "api.sock"

    def refusing_lstat(path: str, *, dir_fd: int | None = None) -> object:
        raise OSError(13, "Permission denied")

    monkeypatch.setattr("mitmproxy_cli.api.server.os.lstat", refusing_lstat)
    with pytest.raises(ApiServerError, match="cannot inspect"):
        ApiServer(_empty_app()).bind(UnixAddress(path))


def test_bind_unix_cleans_up_when_listen_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "api.sock"

    class RefusingListen(socket.socket):
        def listen(self, backlog: int = 16) -> None:
            raise OSError(24, "Too many open files")

    monkeypatch.setattr("mitmproxy_cli.api.server.socket.socket", RefusingListen)
    with pytest.raises(ApiServerError, match="cannot bind"):
        ApiServer(_empty_app()).bind(UnixAddress(path))
    # bind() succeeded before listen() failed; our socket file must not survive.
    assert not path.exists()


def test_cli_abort_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import sys

    from mitmproxy_cli.cli import main as main_module

    def aborting(*args: object, **kwargs: object) -> None:
        raise Abort()

    monkeypatch.setattr(main_module.cli, "main", aborting)
    old_stderr = sys.stderr
    sys.stderr = io.StringIO()
    try:
        code = main(["status"])
    finally:
        captured = sys.stderr.getvalue()
        sys.stderr = old_stderr
    assert code == 130
    assert "Aborted!" in captured


def test_render_flow_list_shows_non_http_flows() -> None:
    from mitmproxy.test import tflow

    from mitmproxy_cli.api.flows import summarize

    summary = summarize(tflow.ttcpflow())
    result = FlowList(
        flows=[summary], total=1, limit=1, offset=0, order=SortOrder.DESC, filter=None
    )
    line = render_flow_list(result).splitlines()[1]
    assert "TCP" in line
    assert "address:22" in line  # no URL: the server address stands in


def test_render_command_lines_without_output() -> None:
    from mitmproxy_cli.cli.manifest import CommandDoc

    doc = CommandDoc(
        name="quiet",
        summary="Quiet.",
        description="Quiet.",
        usage="mitmproxy-cli quiet",
        arguments=[],
        options=[],
        output="",
        examples=[],
    )
    lines = _command_lines(doc)
    assert any("quiet  -  Quiet." in line for line in lines)
    assert not any(line.startswith("  output:") for line in lines)
