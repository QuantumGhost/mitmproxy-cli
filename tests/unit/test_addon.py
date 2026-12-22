"""The mitmproxy addon: options, lifecycle and mitmproxy integration."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
import socket
from types import SimpleNamespace
from typing import cast

import httpx2
from mitmproxy import ctx
from mitmproxy import exceptions
from mitmproxy import options
from mitmproxy.addons.proxyserver import Proxyserver
from mitmproxy.addons.view import View
from mitmproxy.test import taddons
import pytest

from mitmproxy_cli.addressing import ApiAddress
from mitmproxy_cli.addressing import default_socket_path
from mitmproxy_cli.api import addon as addon_module
from mitmproxy_cli.api.addon import OPTION_API
from mitmproxy_cli.api.addon import AgentApiAddon
from mitmproxy_cli.api.addon import _is_loopback
from mitmproxy_cli.api.server import ApiServer
from mitmproxy_cli.api.store import ViewFlowSource
from mitmproxy_cli.api.store import find_addon
from tests.support import run


def add_addon(tctx: taddons.context, address: str, token: str | None = None) -> AgentApiAddon:
    addon = AgentApiAddon()
    tctx.master.addons.add(addon)
    options = {"agent_api": address}
    if token is not None:
        options["agent_api_token"] = token
    tctx.configure(addon, **options)
    return addon


def server_address(addon: AgentApiAddon) -> ApiAddress | None:
    """The address the addon currently serves; None while it is disabled."""
    return addon._context.address


async def get_status(path: Path, token: str | None = None) -> httpx2.Response:
    transport = httpx2.AsyncHTTPTransport(uds=str(path))
    headers = {"Authorization": f"Bearer mitmproxy-{token}"} if token is not None else None
    async with httpx2.AsyncClient(
        transport=transport, base_url="http://mitmproxy", headers=headers
    ) as client:
        return await client.get("/api/v1/status")


def test_load_registers_the_option() -> None:
    with taddons.context() as tctx:
        addon = AgentApiAddon()
        tctx.master.addons.add(addon)
        assert tctx.options.agent_api == f"unix://{default_socket_path()}"
        assert find_addon(tctx.master.addons, AgentApiAddon) is addon


def test_configure_rejects_an_invalid_address() -> None:
    with taddons.context() as tctx:
        addon = AgentApiAddon()
        tctx.master.addons.add(addon)
        with pytest.raises(exceptions.OptionsError, match="Invalid value for agent_api"):
            tctx.configure(addon, agent_api="ftp://localhost")
        with pytest.raises(exceptions.OptionsError, match="Invalid value for agent_api"):
            tctx.configure(addon, agent_api="http://localhost:not-a-port")


def test_configure_ignores_unrelated_options() -> None:
    with taddons.context() as tctx:
        addon = add_addon(tctx, "off")
        addon.configure({"connection_strategy"})
        addon.configure(set())
        assert addon._address is None


def test_option_must_be_a_string(monkeypatch: pytest.MonkeyPatch) -> None:
    with taddons.context() as tctx:
        addon = add_addon(tctx, "off")
        monkeypatch.setattr(ctx, "options", cast(options.Options, SimpleNamespace(agent_api=5)))
        with pytest.raises(TypeError, match="must be a string"):
            addon.configure({OPTION_API})


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("localhost", True),
        ("127.0.0.1", True),
        ("::1", True),
        ("127.0.0.2", True),
        ("0.0.0.0", False),
        ("192.168.1.10", False),
        ("mitmproxy.internal", False),
    ],
)
def test_is_loopback(host: str, loopback: bool) -> None:
    assert _is_loopback(host) is loopback


def test_running_serves_until_done(tmp_path: Path) -> None:
    path = tmp_path / "api.sock"

    async def scenario() -> None:
        with taddons.context() as tctx:
            addon = add_addon(tctx, f"unix://{path}")
            addon.running()
            await asyncio.sleep(0.05)
            assert path.exists()
            response = await get_status(path)
            assert response.status_code == 200
            assert response.json()["api"]["path"] == str(path)
            assert server_address(addon) is not None

            addon.done()
            assert not path.exists()
            assert server_address(addon) is None

    run(scenario())


def test_off_disables_the_api(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    async def scenario() -> None:
        with taddons.context() as tctx:
            addon = add_addon(tctx, "off")
            with caplog.at_level(logging.INFO, logger="mitmproxy_cli.api.addon"):
                addon.running()
                await asyncio.sleep(0.05)
                assert server_address(addon) is None
                addon.done()
            assert "agent API disabled" in caplog.text

    run(scenario())


def test_http_transport_generates_a_token(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """HTTP without a configured token must not serve unauthenticated."""

    async def scenario() -> None:
        with taddons.context() as tctx:
            addon = add_addon(tctx, "http://0.0.0.0:0")
            with caplog.at_level(logging.INFO, logger="mitmproxy_cli.api.addon"):
                addon.running()
                await asyncio.sleep(0.05)
                address = server_address(addon)
                assert address is not None
                assert address.transport == "http"
                assert "requires a token" in caplog.text
                assert "MITMPROXY_CLI_TOKEN=" in caplog.text
                token = addon._token
                assert token is not None and len(token) >= 32
                addon.done()

    run(scenario())


def test_http_transport_with_configured_token(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async def scenario() -> None:
        with taddons.context() as tctx:
            addon = add_addon(tctx, "http://0.0.0.0:0", token="secret-psk")
            with caplog.at_level(logging.INFO, logger="mitmproxy_cli.api.addon"):
                addon.running()
                await asyncio.sleep(0.05)
                assert addon._token == "secret-psk"
                assert "requires a token" not in caplog.text
                # Non-loopback HTTP still warns that the endpoint is reachable.
                assert "still requires the token" in caplog.text
                addon.done()

    run(scenario())


def test_unix_socket_without_token_serves_unauthenticated(tmp_path: Path) -> None:
    async def scenario() -> None:
        with taddons.context() as tctx:
            addon = add_addon(tctx, f"unix://{tmp_path / 'api.sock'}")
            addon.running()
            await asyncio.sleep(0.05)
            assert addon._token is None
            status = await get_status(tmp_path / "api.sock")
            assert status.status_code == 200  # no Authorization header sent
            addon.done()

    run(scenario())


def test_unix_socket_with_token_requires_authorization(tmp_path: Path) -> None:
    async def scenario() -> None:
        with taddons.context() as tctx:
            addon = add_addon(tctx, f"unix://{tmp_path / 'api.sock'}", token="sock-psk")
            addon.running()
            await asyncio.sleep(0.05)
            anonymous = await get_status(tmp_path / "api.sock")
            assert anonymous.status_code == 401
            assert anonymous.json()["error"]["code"] == "unauthorized"
            authorized = await get_status(tmp_path / "api.sock", token="sock-psk")
            assert authorized.status_code == 200
            addon.done()

    run(scenario())


def test_start_failure_is_logged_and_startup_stops(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A bind failure must not be swallowed silently: mitmproxy's startup error
    check turns any logged ERROR into a process exit, in every frontend."""
    path = tmp_path / "api.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)

    async def scenario() -> None:
        with taddons.context() as tctx:
            addon = add_addon(tctx, f"unix://{path}")
            with caplog.at_level(logging.ERROR, logger="mitmproxy_cli.api.addon"):
                addon.running()
                await asyncio.sleep(0.05)
            assert server_address(addon) is None
            assert any(
                "already served by another process" in record.message for record in caplog.records
            )
            addon.done()

    try:
        run(scenario())
    finally:
        listener.close()


def test_changing_the_option_restarts_the_api(tmp_path: Path) -> None:
    first = tmp_path / "first.sock"
    second = tmp_path / "second.sock"

    async def scenario() -> None:
        with taddons.context() as tctx:
            addon = add_addon(tctx, f"unix://{first}")
            addon.running()
            await asyncio.sleep(0.05)

            tctx.configure(addon, agent_api=f"unix://{second}")
            await asyncio.sleep(0.05)
            assert not first.exists()
            assert (await get_status(second)).status_code == 200

            tctx.configure(addon, agent_api="off")
            await asyncio.sleep(0.05)
            assert not second.exists()
            assert server_address(addon) is None
            addon.done()

    run(scenario())


def test_done_before_the_server_started(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = tmp_path / "api.sock"

    async def scenario() -> None:
        with taddons.context() as tctx:
            addon = add_addon(tctx, f"unix://{path}")
            addon.running()
            addon.done()  # before the serve task had a chance to run
            await asyncio.sleep(0.05)
            assert not path.exists()

    with caplog.at_level(logging.ERROR, logger="mitmproxy_cli.api.addon"):
        run(scenario())
    assert caplog.records == []


def test_replaced_while_the_server_is_starting(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    first = tmp_path / "first.sock"
    second = tmp_path / "second.sock"

    async def scenario() -> None:
        with taddons.context() as tctx:
            addon = add_addon(tctx, f"unix://{first}")
            addon.running()
            await asyncio.sleep(0)  # the serve task is now inside asyncio's server setup
            tctx.configure(addon, agent_api=f"unix://{second}")
            await asyncio.sleep(0.05)
            assert not first.exists()
            assert (await get_status(second)).status_code == 200
            addon.done()

    with caplog.at_level(logging.ERROR, logger="mitmproxy_cli.api.addon"):
        run(scenario())
    assert caplog.records == []


def test_serve_failure_is_logged(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "api.sock"

    async def broken_serve(self: ApiServer) -> None:
        raise RuntimeError("serve failed")

    async def scenario() -> None:
        with taddons.context() as tctx:
            addon = add_addon(tctx, f"unix://{path}")
            monkeypatch.setattr(ApiServer, "serve", broken_serve)
            addon.running()
            await asyncio.sleep(0.05)
            assert addon._server is not None  # kept, but stopped
            addon.done()

    with caplog.at_level(logging.ERROR, logger="mitmproxy_cli.api.addon"):
        run(scenario())
    assert "agent API could not be started" in caplog.text


def test_flow_store_is_added_when_missing() -> None:
    async def scenario() -> None:
        with taddons.context() as tctx:
            addon = add_addon(tctx, "off")
            assert addon._flow_source() is None
            addon.running()  # mitmdump has no View; the addon adds one
            source = addon._flow_source()
            assert isinstance(source, ViewFlowSource)
            assert sum(isinstance(a, View) for a in tctx.master.addons.chain) == 1
            addon.done()

    run(scenario())


def test_existing_flow_store_is_reused() -> None:
    async def scenario() -> None:
        with taddons.context() as tctx:
            view = View()
            tctx.master.addons.add(view)
            addon = add_addon(tctx, "off")
            addon.running()
            assert isinstance(addon._flow_source(), ViewFlowSource)
            assert sum(isinstance(a, View) for a in tctx.master.addons.chain) == 1
            addon.done()

    run(scenario())


def test_view_filter_and_proxy_servers() -> None:
    with taddons.context() as tctx:
        tctx.master.addons.add(View())
        addon = add_addon(tctx, "off")
        assert addon._view_filter() is None
        tctx.options.update(view_filter="~u example.com")
        assert addon._view_filter() == "~u example.com"

        assert addon._proxy_servers() == []
        tctx.master.addons.add(Proxyserver())
        assert addon._proxy_servers() == []  # registered, but no server is listening


def test_addon_module_exports_the_instance_list() -> None:
    assert isinstance(addon_module.AgentApiAddon(), AgentApiAddon)


def test_flow_source_protocol_is_structural() -> None:
    sources: list[ViewFlowSource] = [ViewFlowSource(View())]
    assert sources[0].count() == 0
