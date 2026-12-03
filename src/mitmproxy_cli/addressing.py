"""Where the agent API listens, and how the CLI finds it.

Shared by the addon and the CLI so that both agree on the defaults.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import os
from pathlib import Path
import tempfile
from typing import Literal
from urllib.parse import urlsplit

DEFAULT_HTTP_HOST = "localhost"
DEFAULT_HTTP_PORT = 18765
"""Registered-range port below the Linux ephemeral range (32768+), unassigned in /etc/services."""

SOCKET_NAME = "mitmproxy.sock"
DISABLED = "off"


class AddressError(ValueError):
    """The address specification cannot be used."""


@dataclass(frozen=True, slots=True)
class UnixAddress:
    """A Unix domain socket."""

    path: Path

    @property
    def transport(self) -> Literal["unix"]:
        return "unix"

    def __str__(self) -> str:
        return f"unix://{self.path}"


@dataclass(frozen=True, slots=True)
class HttpAddress:
    """A TCP socket speaking plain HTTP."""

    host: str
    port: int

    @property
    def transport(self) -> Literal["http"]:
        return "http"

    def __str__(self) -> str:
        return f"http://{self.host}:{self.port}"


ApiAddress = UnixAddress | HttpAddress


def _user_tag() -> str:
    """A per-user suffix for the fallback runtime directory."""
    getuid = getattr(os, "getuid", None)
    return str(getuid()) if getuid is not None else "user"


def default_socket_path(environ: Mapping[str, str] | None = None) -> Path:
    """``$XDG_RUNTIME_DIR/mitmproxy.sock``, or a per-user directory below the temp dir."""
    env = os.environ if environ is None else environ
    runtime_dir = env.get("XDG_RUNTIME_DIR", "").strip()
    if runtime_dir:
        return Path(runtime_dir) / SOCKET_NAME
    # The XDG base directory spec falls back to /tmp. The socket carries captured
    # traffic, so it goes into a directory of our own instead of a shared one.
    return Path(tempfile.gettempdir()) / f"mitmproxy-{_user_tag()}" / SOCKET_NAME


def parse_address(spec: str) -> ApiAddress | None:
    """Parse an ``agent_api`` value; ``None`` means the API is disabled.

    Accepted forms: ``off``, ``unix:///absolute/path``, ``/absolute/path`` and
    ``http://[host][:port]``.
    """
    text = spec.strip()
    if not text or text.lower() == DISABLED:
        return None
    if text.startswith("/"):
        return UnixAddress(Path(text))

    parts = urlsplit(text)
    if parts.scheme == "unix":
        if parts.netloc or not parts.path.startswith("/"):
            raise AddressError(
                f"unix socket path must be absolute: {spec!r} (use unix:///absolute/path)"
            )
        return UnixAddress(Path(parts.path))
    if parts.scheme == "http":
        if parts.username is not None or parts.path not in ("", "/") or parts.query:
            raise AddressError(
                f"http address must be http://[host][:port] without user info or path: {spec!r}"
            )
        try:
            port = parts.port
        except ValueError as exc:
            raise AddressError(f"invalid port in {spec!r}: {exc}") from exc
        host = parts.hostname or DEFAULT_HTTP_HOST
        return HttpAddress(host, DEFAULT_HTTP_PORT if port is None else port)
    raise AddressError(
        f"unsupported address {spec!r}: expected unix:///path, http://host:port or {DISABLED}"
    )
