"""End-to-end: the addon inside the mitmproxy terminal UI.

The tui needs a terminal, so it runs on a pty; everything else is the same
machinery as the other frontends.
"""

from __future__ import annotations

from collections.abc import Iterator
import os
from pathlib import Path
import time

import pytest

from mitmproxy_cli.models import FlowDetail
from mitmproxy_cli.models import FlowList
from tests import mitmproxy_driver as driver
from tests.origin import OriginServer


@pytest.fixture
def tui(tmp_path: Path) -> Iterator[driver.MitmproxyProcess]:
    process = driver.MitmproxyProcess(
        "mitmproxy",
        agent_api=f"unix://{tmp_path / 'mitmproxy.sock'}",
        proxy_port=driver.free_port(),
        confdir=tmp_path / "confdir",
        with_pty=True,
    )
    process.wait_for_socket(tmp_path / "mitmproxy.sock")
    yield process
    # SIGTERM runs the done hook as well, so the socket is cleaned up.
    process._process.terminate()
    process._process.wait(timeout=15)
    if process.pty_master is not None:
        os.close(process.pty_master)


def test_tui_serves_the_agent_api(tui: driver.MitmproxyProcess, tmp_path: Path) -> None:
    address = str(tmp_path / "mitmproxy.sock")

    with OriginServer() as origin:
        result = driver.http_request("GET", f"{origin.url}/json", proxy_port=tui.proxy_port)
        assert result.status_code == 200, result.text
        result = driver.http_request("GET", f"{origin.url}/bin", proxy_port=tui.proxy_port)
        assert result.status_code == 200, result.text

    listing = driver.cli_model(FlowList, "flows", "list", address=address)
    assert listing.total == 2
    binary = listing.flows[1]
    assert binary.request is not None
    assert binary.request.path == "/bin"

    code, out, _ = driver.cli("flow", "body", binary.id, address=address)
    assert code == 0
    assert out.encode("utf-8", "surrogateescape") == bytes(range(256)) * 4

    detail = driver.cli_model(FlowDetail, "flow", "show", binary.id, address=address)
    assert detail.response is not None
    assert detail.response.body.binary


def test_tui_removes_the_socket_on_exit(tmp_path: Path) -> None:
    socket_path = tmp_path / "mitmproxy.sock"
    process = driver.MitmproxyProcess(
        "mitmproxy",
        agent_api=f"unix://{socket_path}",
        proxy_port=driver.free_port(),
        confdir=tmp_path / "confdir",
        with_pty=True,
    )
    process.wait_for_socket(socket_path)

    process._process.terminate()
    process._process.wait(timeout=15)

    deadline = time.monotonic() + 10
    while socket_path.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not socket_path.exists()

    if process.pty_master is not None:
        os.close(process.pty_master)
