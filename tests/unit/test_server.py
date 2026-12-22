"""Binding, serving and stopping the API server."""

from __future__ import annotations

from pathlib import Path
import socket
import stat

from aiohttp import web
import httpx2
import pytest

from mitmproxy_cli.addressing import ApiAddress
from mitmproxy_cli.addressing import HttpAddress
from mitmproxy_cli.addressing import UnixAddress
from mitmproxy_cli.api.server import ApiServer
from mitmproxy_cli.api.server import ApiServerError
from tests.support import run


def bound_address(server: ApiServer) -> ApiAddress | None:
    """Read server.address through a function so type narrowing does not freeze it."""
    return server.address


def make_app() -> web.Application:
    async def ping(request: web.Request) -> web.Response:
        return web.Response(text="pong")

    app = web.Application()
    app.router.add_get("/ping", ping)
    return app


def listening_socket(path: Path) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(str(path))
    sock.listen(1)
    return sock


def test_bind_unix_creates_a_private_socket(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "api.sock"
    server = ApiServer(make_app())
    assert bound_address(server) is None

    bound = server.bind(UnixAddress(path))

    assert bound == UnixAddress(path)
    assert bound_address(server) == UnixAddress(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700

    server.stop()
    assert not path.exists()
    assert bound_address(server) is None
    server.stop()  # idempotent


def test_bind_unix_replaces_a_stale_socket(tmp_path: Path) -> None:
    path = tmp_path / "api.sock"
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(path))
    stale.close()  # leaves the socket file behind, as a crashed process would

    server = ApiServer(make_app())
    server.bind(UnixAddress(path))
    server.stop()
    assert not path.exists()


def test_bind_unix_refuses_a_socket_in_use(tmp_path: Path) -> None:
    path = tmp_path / "api.sock"
    listener = listening_socket(path)
    try:
        with pytest.raises(ApiServerError, match="already served by another process"):
            ApiServer(make_app()).bind(UnixAddress(path))
    finally:
        listener.close()
    assert path.exists()


def test_bind_unix_refuses_a_file(tmp_path: Path) -> None:
    path = tmp_path / "api.sock"
    path.write_text("not a socket")
    with pytest.raises(ApiServerError, match="is not a socket"):
        ApiServer(make_app()).bind(UnixAddress(path))
    assert path.read_text() == "not a socket"


def test_bind_unix_reports_an_unusable_parent(tmp_path: Path) -> None:
    parent = tmp_path / "file"
    parent.write_text("x")
    with pytest.raises(ApiServerError, match="cannot create"):
        ApiServer(make_app()).bind(UnixAddress(parent / "api.sock"))


def test_bind_twice_is_refused(tmp_path: Path) -> None:
    server = ApiServer(make_app())
    server.bind(UnixAddress(tmp_path / "api.sock"))
    try:
        with pytest.raises(ApiServerError, match="already bound"):
            server.bind(UnixAddress(tmp_path / "other.sock"))
    finally:
        server.stop()


def test_serve_requires_bind() -> None:
    async def scenario() -> None:
        with pytest.raises(ApiServerError, match="bind\\(\\) must be called"):
            await ApiServer(make_app()).serve()

    run(scenario())


def test_serve_unix_socket(tmp_path: Path) -> None:
    path = tmp_path / "api.sock"

    async def scenario() -> None:
        server = ApiServer(make_app())
        server.bind(UnixAddress(path))
        await server.serve()
        transport = httpx2.AsyncHTTPTransport(uds=str(path))
        async with httpx2.AsyncClient(transport=transport, base_url="http://mitmproxy") as client:
            response = await client.get("/ping")
        assert response.status_code == 200
        assert response.text == "pong"
        server.stop()

    run(scenario())
    assert not path.exists()


def test_stop_before_serve_frees_the_socket(tmp_path: Path) -> None:
    path = tmp_path / "api.sock"
    first = ApiServer(make_app())
    first.bind(UnixAddress(path))
    first.stop()
    assert not path.exists()

    second = ApiServer(make_app())  # would fail if the first socket were still listening
    second.bind(UnixAddress(path))
    second.stop()


def test_stop_keeps_a_socket_file_that_was_replaced(tmp_path: Path) -> None:
    path = tmp_path / "api.sock"
    server = ApiServer(make_app())
    server.bind(UnixAddress(path))
    path.unlink()
    path.write_text("someone else's file")

    server.stop()

    assert path.read_text() == "someone else's file"


def test_serve_failure_closes_the_bound_sockets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "api.sock"

    class BrokenRunner:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        async def setup(self) -> None:
            raise RuntimeError("no runner")

    async def scenario() -> None:
        server = ApiServer(make_app())
        server.bind(UnixAddress(path))
        monkeypatch.setattr("mitmproxy_cli.api.server.web.AppRunner", BrokenRunner)
        with pytest.raises(RuntimeError, match="no runner"):
            await server.serve()

    run(scenario())
    ApiServer(make_app()).bind(UnixAddress(path))  # the first sockets are closed


def test_serve_tcp() -> None:
    async def scenario() -> None:
        server = ApiServer(make_app())
        bound = server.bind(HttpAddress("localhost", 0))
        assert isinstance(bound, HttpAddress)
        assert bound.port != 0
        await server.serve()
        async with httpx2.AsyncClient(base_url=f"http://localhost:{bound.port}") as client:
            assert (await client.get("/ping")).text == "pong"
        server.stop()

    run(scenario())


def test_bind_tcp_reports_address_in_use() -> None:
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    holder.bind(("127.0.0.1", 0))
    holder.listen(1)
    port = holder.getsockname()[1]
    try:
        with pytest.raises(ApiServerError, match="address already in use"):
            ApiServer(make_app()).bind(HttpAddress("127.0.0.1", port))
    finally:
        holder.close()


def test_bind_tcp_reports_unresolvable_host() -> None:
    with pytest.raises(ApiServerError, match="cannot resolve"):
        ApiServer(make_app()).bind(HttpAddress("no-such-host.invalid", 0))


def test_bind_tcp_skips_addresses_it_cannot_bind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 192.0.2.1 is TEST-NET-1: routable nowhere, so binding it fails.
    unusable = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 0))
    loopback = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))

    def mixed_getaddrinfo(*args: object, **kwargs: object) -> list[tuple[object, ...]]:
        return [unusable, loopback]

    monkeypatch.setattr(socket, "getaddrinfo", mixed_getaddrinfo)
    server = ApiServer(make_app())
    bound = server.bind(HttpAddress("localhost", 0))
    assert isinstance(bound, HttpAddress)
    server.stop()

    # With no usable address left the failure is reported instead.
    def failing_getaddrinfo(*args: object, **kwargs: object) -> list[tuple[object, ...]]:
        return [unusable]

    monkeypatch.setattr(socket, "getaddrinfo", failing_getaddrinfo)
    with pytest.raises(ApiServerError, match="cannot bind"):
        ApiServer(make_app()).bind(HttpAddress("localhost", 0))
