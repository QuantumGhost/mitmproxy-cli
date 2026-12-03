"""The mitmproxy addon that serves the agent API."""

from __future__ import annotations

import asyncio
import ipaddress
import logging

from mitmproxy import ctx
from mitmproxy import exceptions
from mitmproxy import hooks
from mitmproxy.addonmanager import Loader
from mitmproxy.addons.proxyserver import Proxyserver
from mitmproxy.addons.view import View

from mitmproxy_cli.addressing import DISABLED
from mitmproxy_cli.addressing import AddressError
from mitmproxy_cli.addressing import ApiAddress
from mitmproxy_cli.addressing import HttpAddress
from mitmproxy_cli.addressing import UnixAddress
from mitmproxy_cli.addressing import default_socket_path
from mitmproxy_cli.addressing import parse_address
from mitmproxy_cli.api.app import ApiContext
from mitmproxy_cli.api.app import create_app
from mitmproxy_cli.api.flows import format_address
from mitmproxy_cli.api.server import ApiServer
from mitmproxy_cli.api.server import ApiServerError
from mitmproxy_cli.api.store import FlowSource
from mitmproxy_cli.api.store import ViewFlowSource
from mitmproxy_cli.api.store import find_addon
from mitmproxy_cli.models import ProxyServerView

logger = logging.getLogger(__name__)

OPTION_API = "agent_api"
OPTION_HELP = (
    "Address of the agent API served by the mitmproxy-cli addon: "
    "unix:///absolute/path, http://[host][:port], or off to disable it. "
    "Defaults to unix://$XDG_RUNTIME_DIR/mitmproxy.sock."
)


def _option_str(name: str) -> str:
    """Read a string option.  mitmproxy types option values as Any."""
    value = getattr(ctx.options, name)
    if not isinstance(value, str):
        raise TypeError(f"option {name} must be a string, got {type(value).__name__}")
    return value


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


class AgentApiAddon:
    """Serves captured flows to the ``mitmproxy-cli`` command line tool.

    Works in every mitmproxy frontend: the hooks are the same and the flows
    come from the ``View`` addon that tui and mitmweb share.
    """

    name = "agent-api"

    def __init__(self) -> None:
        self._address: ApiAddress | None = None
        self._running = False
        self._server: ApiServer | None = None
        # Keeps a strong reference to the task; asyncio only holds a weak one.
        self._task: asyncio.Task[None] | None = None
        self._context = ApiContext(
            flows=self._flow_source,
            proxy_servers=self._proxy_servers,
            view_filter=self._view_filter,
        )

    def load(self, loader: Loader) -> None:
        loader.add_option(OPTION_API, str, str(UnixAddress(default_socket_path())), OPTION_HELP)

    def configure(self, updated: set[str]) -> None:
        if OPTION_API not in updated:
            return
        try:
            address = parse_address(_option_str(OPTION_API))
        except AddressError as exc:
            raise exceptions.OptionsError(f"Invalid value for {OPTION_API}: {exc}") from exc
        if address == self._address:
            return
        self._address = address
        if self._running:
            self._start()

    def running(self) -> None:
        self._running = True
        self._ensure_flow_store()
        self._start()

    def done(self) -> None:
        self._running = False
        self._stop()

    def _ensure_flow_store(self) -> None:
        """Give mitmdump, which keeps no flows of its own, a ``View`` to read from."""
        if find_addon(ctx.master.addons, View) is not None:
            return
        view = View()
        ctx.master.addons.add(view)
        # AddonManager.add only runs the load hook; apply the options set so far.
        ctx.master.addons.invoke_addon_sync(view, hooks.ConfigureHook(set(ctx.options.keys())))

    def _start(self) -> None:
        """Bind the configured address and start serving it on the running loop."""
        self._stop()
        address = self._address
        if address is None:
            logger.info("agent API disabled (%s=%s)", OPTION_API, DISABLED)
            return

        server = ApiServer(create_app(self._context))
        try:
            bound = server.bind(address)
        except ApiServerError as exc:
            server.stop()
            # Raising would only be swallowed by mitmproxy's addon manager; logging the
            # error makes every frontend's startup check terminate the process instead.
            logger.error("cannot start the agent API (%s=%s): %s", OPTION_API, address, exc)
            return
        self._server = server
        self._context.address = bound
        self._task = asyncio.get_running_loop().create_task(self._serve(server), name="agent-api")
        if isinstance(bound, HttpAddress) and not _is_loopback(bound.host):
            logger.warning(
                "agent API is listening on %s without authentication; "
                "anyone who can reach it can read the captured traffic",
                bound,
            )
        logger.info("agent API listening on %s", bound)

    def _stop(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.stop()
        self._context.address = None
        # A serve task that is still pending is left to finish: it notices that its
        # server is no longer the current one and closes it.

    async def _serve(self, server: ApiServer) -> None:
        if self._server is not server:
            server.stop()  # replaced or stopped before it even started
            return
        try:
            await server.serve()
        except Exception:
            logger.exception("agent API could not be started")
            server.stop()
        else:
            if self._server is not server:
                server.stop()  # replaced or stopped while it was still starting

    def _flow_source(self) -> FlowSource | None:
        view = find_addon(ctx.master.addons, View)
        return ViewFlowSource(view) if view is not None else None

    def _proxy_servers(self) -> list[ProxyServerView]:
        proxyserver = find_addon(ctx.master.addons, Proxyserver)
        if proxyserver is None:
            return []
        return [
            ProxyServerView(
                mode=str(instance.mode.full_spec),
                listen=[
                    formatted
                    for addr in instance.listen_addrs
                    if (formatted := format_address(addr)) is not None
                ],
            )
            for instance in proxyserver.servers
        ]

    def _view_filter(self) -> str | None:
        value = getattr(ctx.options, "view_filter", None)
        return value if isinstance(value, str) else None
