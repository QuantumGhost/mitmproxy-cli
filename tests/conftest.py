"""Fixtures shared by unit and integration tests."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from mitmproxy_cli.addressing import UnixAddress
from mitmproxy_cli.api.app import ApiContext
from mitmproxy_cli.models import ProxyServerView
from tests.support import ApiHarness
from tests.support import ApiServerThread
from tests.support import ListFlowSource


@pytest.fixture
def api(tmp_path: Path) -> Iterator[ApiHarness]:
    """An API server on a Unix socket, backed by an in-memory flow list."""
    source = ListFlowSource([])
    context = ApiContext(
        flows=lambda: source,
        proxy_servers=lambda: [ProxyServerView(mode="regular", listen=["127.0.0.1:8080"])],
        view_filter=lambda: None,
        store_streamed_bodies=lambda: False,
        auth=lambda: None,
    )
    thread = ApiServerThread(context, UnixAddress(tmp_path / "api.sock"))
    address = thread.start()
    try:
        yield ApiHarness(address=address, source=source, context=context)
    finally:
        thread.close()
