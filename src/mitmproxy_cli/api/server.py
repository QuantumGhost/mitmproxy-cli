"""The listening socket and aiohttp runner of the agent API."""

from __future__ import annotations

import asyncio
from collections.abc import Generator
import contextlib
from dataclasses import dataclass
import errno
import logging
import os
from pathlib import Path
import socket
import stat

from aiohttp import web

from mitmproxy_cli.addressing import ApiAddress
from mitmproxy_cli.addressing import HttpAddress
from mitmproxy_cli.addressing import UnixAddress

logger = logging.getLogger(__name__)

BACKLOG = 128
_SOCKET_UMASK = 0o177
_PRIVATE_DIR_MODE = 0o700
_PROBE_TIMEOUT = 0.5


class ApiServerError(Exception):
    """The API server could not be started."""


@dataclass(frozen=True, slots=True)
class Listener:
    """Sockets that are bound and listening but not yet attached to an event loop."""

    address: ApiAddress
    sockets: tuple[socket.socket, ...]
    inode: int | None
    """Inode of the socket file of a Unix listener, so that only ours is removed."""


@contextlib.contextmanager
def _umask(mask: int) -> Generator[None, None, None]:
    previous = os.umask(mask)
    try:
        yield
    finally:
        os.umask(previous)


def _close_all(sockets: list[socket.socket]) -> None:
    for sock in sockets:
        sock.close()


def _is_listening(path: Path) -> bool:
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(_PROBE_TIMEOUT)
    try:
        probe.connect(str(path))
    except OSError:
        return False
    finally:
        probe.close()
    return True


def _clear_stale_socket(path: Path) -> None:
    """Remove a socket file left behind by a crashed process; refuse anything else."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ApiServerError(f"cannot inspect {path}: {exc.strerror or exc}") from exc
    if not stat.S_ISSOCK(info.st_mode):
        raise ApiServerError(f"{path} already exists and is not a socket")
    if _is_listening(path):
        raise ApiServerError(
            f"{path} is already served by another process; stop it or choose another address"
        )
    with contextlib.suppress(OSError):
        path.unlink()


def _remove_socket_file(path: Path, inode: int) -> None:
    """Remove the socket file if it is still the one we created."""
    try:
        if os.lstat(path).st_ino == inode:
            path.unlink()
    except OSError:
        logger.debug("could not remove %s", path, exc_info=True)


def _bind_unix(path: Path) -> Listener:
    if not hasattr(socket, "AF_UNIX"):  # pragma: no cover - POSIX only
        raise ApiServerError(
            "unix sockets are not available on this platform; use http://host:port"
        )
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=_PRIVATE_DIR_MODE)
    except OSError as exc:
        raise ApiServerError(f"cannot create {path.parent}: {exc.strerror or exc}") from exc
    _clear_stale_socket(path)

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    inode: int | None = None
    try:
        # The socket carries captured traffic: keep it readable by its owner only.
        with _umask(_SOCKET_UMASK):
            sock.bind(str(path))
        inode = os.lstat(path).st_ino
        sock.listen(BACKLOG)
    except OSError as exc:
        sock.close()
        if inode is not None:
            _remove_socket_file(path, inode)
        raise ApiServerError(f"cannot bind {path}: {exc.strerror or exc}") from exc
    return Listener(address=UnixAddress(path), sockets=(sock,), inode=inode)


def _bind_tcp(address: HttpAddress) -> Listener:
    try:
        infos = socket.getaddrinfo(
            address.host, address.port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE
        )
    except socket.gaierror as exc:
        raise ApiServerError(f"cannot resolve {address.host}: {exc}") from exc

    sockets: list[socket.socket] = []
    failure: OSError | None = None
    for family, socktype, proto, _canonical, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(sockaddr)
            sock.listen(BACKLOG)
        except OSError as exc:
            sock.close()
            if exc.errno == errno.EADDRINUSE:
                _close_all(sockets)
                raise ApiServerError(f"cannot bind {address}: address already in use") from exc
            # e.g. IPv6 unavailable on this host: another address may still work.
            failure = failure or exc
            continue
        sockets.append(sock)

    if not sockets:
        reason = failure.strerror if failure is not None else None
        raise ApiServerError(f"cannot bind {address}: {reason or 'no usable address'}")
    port = int(sockets[0].getsockname()[1])
    return Listener(address=HttpAddress(address.host, port), sockets=tuple(sockets), inode=None)


def _bind(address: ApiAddress) -> Listener:
    if isinstance(address, UnixAddress):
        return _bind_unix(address.path)
    return _bind_tcp(address)


class ApiServer:
    """Owns one listening API endpoint.

    ``bind`` and ``stop`` are synchronous so that mitmproxy's lifecycle hooks
    can report problems right away; ``serve`` hands the bound sockets to the
    running event loop.
    """

    def __init__(self, app: web.Application) -> None:
        self._app = app
        self._address: ApiAddress | None = None
        self._inode: int | None = None
        self._pending: tuple[socket.socket, ...] = ()
        self._runner: web.AppRunner | None = None
        self._servers: list[asyncio.AbstractServer] = []

    @property
    def address(self) -> ApiAddress | None:
        return self._address

    def bind(self, address: ApiAddress) -> ApiAddress:
        """Bind and listen.  Returns the address in use, with an ephemeral port resolved."""
        if self._address is not None:
            raise ApiServerError("the API server is already bound")
        listener = _bind(address)
        self._address = listener.address
        self._inode = listener.inode
        self._pending = listener.sockets
        return listener.address

    async def serve(self) -> None:
        """Attach the bound sockets to the running event loop."""
        pending, self._pending = self._pending, ()
        if self._address is None or not pending:
            raise ApiServerError("bind() must be called before serve()")
        runner = web.AppRunner(self._app, access_log=None)
        try:
            await runner.setup()
            self._runner = runner
            factory = runner.server
            if factory is None:  # pragma: no cover - AppRunner.setup always sets it
                raise ApiServerError("aiohttp did not create a request handler")
            loop = asyncio.get_running_loop()
            for sock in pending:
                if isinstance(self._address, UnixAddress):
                    self._servers.append(await loop.create_unix_server(factory, sock=sock))
                else:
                    self._servers.append(await loop.create_server(factory, sock=sock))
        except BaseException:
            _close_all(list(pending))
            raise

    def stop(self) -> None:
        """Stop listening.  Safe to call at any time, also from synchronous code.

        The application has no shutdown or cleanup signals and its handlers hold
        no resources, so closing the listener is all there is to do; requests
        that are already running finish on their own.
        """
        servers = self._servers
        self._servers = []
        for server in servers:
            server.close()
        pending, self._pending = self._pending, ()
        _close_all(list(pending))
        address, self._address = self._address, None
        inode, self._inode = self._inode, None
        if isinstance(address, UnixAddress) and inode is not None:
            _remove_socket_file(address.path, inode)
