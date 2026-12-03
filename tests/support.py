"""Helpers shared by the tests."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from dataclasses import dataclass
import threading

from mitmproxy import flow

from mitmproxy_cli.addressing import ApiAddress
from mitmproxy_cli.addressing import UnixAddress
from mitmproxy_cli.api.app import ApiContext
from mitmproxy_cli.api.app import create_app
from mitmproxy_cli.api.server import ApiServer


def run[T](coro: Coroutine[object, object, T]) -> T:
    """Run a coroutine to completion in a fresh event loop."""
    return asyncio.run(coro)


@dataclass
class ListFlowSource:
    """An in-memory stand-in for mitmproxy's flow store."""

    flows: list[flow.Flow]

    def all(self) -> list[flow.Flow]:
        return list(self.flows)

    def get(self, flow_id: str) -> flow.Flow | None:
        return next((f for f in self.flows if f.id == flow_id), None)

    def count(self) -> int:
        return len(self.flows)


class ApiServerThread:
    """Serves an API application on its own event loop in a background thread."""

    def __init__(self, context: ApiContext, address: ApiAddress) -> None:
        self._context = context
        self._address = address
        self._server = ApiServer(create_app(context))
        self._ready = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._error: BaseException | None = None
        self.bound: ApiAddress | None = None

    def start(self) -> ApiAddress:
        self._thread = threading.Thread(target=self._run, name="api-server", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=10):
            raise RuntimeError("the API server did not start")
        if self._error is not None:
            raise self._error
        assert self.bound is not None
        return self.bound

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)

    def _run(self) -> None:
        try:
            asyncio.run(self._main())
        except BaseException as exc:  # reported to start()
            self._error = exc
            self._ready.set()

    async def _main(self) -> None:
        loop = asyncio.get_running_loop()
        try:
            self.bound = self._server.bind(self._address)
            self._context.address = self.bound
            self._ready.set()
            await self._server.serve()
            await loop.run_in_executor(None, self._stop.wait)
        finally:
            self._server.stop()


@dataclass(frozen=True, slots=True)
class ApiHarness:
    """A running API server with an in-memory flow source."""

    address: ApiAddress
    source: ListFlowSource
    context: ApiContext


def unix_socket_path(address: ApiAddress) -> str:
    assert isinstance(address, UnixAddress)
    return str(address.path)
