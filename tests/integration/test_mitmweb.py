"""End-to-end: the addon inside mitmweb."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from mitmproxy_cli.models import FlowDetail
from mitmproxy_cli.models import FlowList
from tests import mitmproxy_driver as driver
from tests.origin import OriginServer


@pytest.fixture
def mitmweb(tmp_path: Path) -> Iterator[driver.MitmproxyProcess]:
    process = driver.MitmproxyProcess(
        "mitmweb",
        agent_api=f"unix://{tmp_path / 'mitmproxy.sock'}",
        proxy_port=driver.free_port(),
        confdir=tmp_path / "confdir",
        extra_args=["--set", "web_open_browser=false", "--set", "web_host=127.0.0.1", "--quiet"],
    )
    process.wait_for_socket(tmp_path / "mitmproxy.sock")
    yield process
    process.wait_for_exit()


def test_web_ui_and_agent_api_coexist(mitmweb: driver.MitmproxyProcess, tmp_path: Path) -> None:
    address = str(tmp_path / "mitmproxy.sock")

    listing = driver.cli_model(FlowList, "flows", "list", address=address)
    assert listing.total == 0

    with OriginServer() as origin:
        result = driver.http_request("GET", f"{origin.url}/json", proxy_port=mitmweb.proxy_port)
        assert result.status_code == 200, result.text
        result = driver.http_request(
            "POST", f"{origin.url}/echo", proxy_port=mitmweb.proxy_port, content=b"a=1"
        )
        assert result.status_code == 201, result.text

    listing = driver.cli_model(FlowList, "flows", "list", address=address)
    assert listing.total == 2
    methods = [f.request.method if f.request is not None else None for f in listing.flows]
    assert methods == ["GET", "POST"]

    detail = driver.cli_model(FlowDetail, "flow", "show", listing.flows[1].id, address=address)
    assert detail.response is not None
    assert detail.response.body.value == "echo:a=1"

    code, text, _ = driver.cli("--output", "text", "flows", "list", address=address)
    assert code == 0
    assert "# 2 of 2 flows" in text


def test_web_flow_store_is_visible_to_agents(
    mitmweb: driver.MitmproxyProcess, tmp_path: Path
) -> None:
    """mitmweb's own flow store is used, so whatever the UI shows, the API shows."""
    address = str(tmp_path / "mitmproxy.sock")

    with OriginServer() as origin:
        driver.http_request("GET", f"{origin.url}/json", proxy_port=mitmweb.proxy_port)
        driver.http_request("GET", f"{origin.url}/gbk", proxy_port=mitmweb.proxy_port)

    listing = driver.cli_model(FlowList, "flows", "list", "--filter", "~u /gbk", address=address)
    assert listing.total == 1
    first = listing.flows[0]
    assert first.request is not None
    assert first.request.path == "/gbk"
