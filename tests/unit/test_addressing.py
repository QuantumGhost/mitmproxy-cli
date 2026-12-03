"""Address parsing and defaults, shared by the addon and the CLI."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile

import pytest

from mitmproxy_cli.addressing import AddressError
from mitmproxy_cli.addressing import HttpAddress
from mitmproxy_cli.addressing import UnixAddress
from mitmproxy_cli.addressing import default_socket_path
from mitmproxy_cli.addressing import parse_address
from mitmproxy_cli.endpoints import API_PREFIX
from mitmproxy_cli.endpoints import flow_path
from mitmproxy_cli.endpoints import request_body_path
from mitmproxy_cli.endpoints import response_body_path


def test_default_socket_path_uses_xdg_runtime_dir() -> None:
    assert default_socket_path({"XDG_RUNTIME_DIR": "/run/user/1000"}) == Path(
        "/run/user/1000/mitmproxy.sock"
    )


def test_default_socket_path_reads_the_process_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/42")
    assert default_socket_path() == Path("/run/user/42/mitmproxy.sock")


@pytest.mark.parametrize("runtime_dir", ["", "   "])
def test_default_socket_path_without_xdg_runtime_dir(runtime_dir: str) -> None:
    path = default_socket_path({"XDG_RUNTIME_DIR": runtime_dir})
    assert path.name == "mitmproxy.sock"
    assert path.parent == Path(tempfile.gettempdir()) / f"mitmproxy-{os.getuid()}"


@pytest.mark.parametrize("spec", ["off", "OFF", " off ", ""])
def test_parse_address_disabled(spec: str) -> None:
    assert parse_address(spec) is None


def test_parse_unix_address() -> None:
    assert parse_address("unix:///run/user/1000/mitmproxy.sock") == UnixAddress(
        Path("/run/user/1000/mitmproxy.sock")
    )
    assert parse_address("  /tmp/agent.sock  ") == UnixAddress(Path("/tmp/agent.sock"))


@pytest.mark.parametrize("spec", ["unix://relative/x.sock", "unix:x.sock", "unix://"])
def test_parse_unix_address_requires_absolute_path(spec: str) -> None:
    with pytest.raises(AddressError, match="must be absolute"):
        parse_address(spec)


def test_parse_http_address() -> None:
    assert parse_address("http://127.0.0.1:9000") == HttpAddress("127.0.0.1", 9000)
    assert parse_address("http://LocalHost") == HttpAddress("localhost", 18765)
    assert parse_address("http://") == HttpAddress("localhost", 18765)
    assert parse_address("http://:9000") == HttpAddress("localhost", 9000)
    assert parse_address("http://[::1]:9000") == HttpAddress("::1", 9000)
    assert parse_address("http://0.0.0.0:0/") == HttpAddress("0.0.0.0", 0)


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ("http://localhost:99999", "invalid port"),
        ("http://localhost:abc", "invalid port"),
        ("https://localhost:443", "unsupported address"),
        ("ftp://localhost", "unsupported address"),
        ("localhost:8080", "unsupported address"),
        ("http://user:secret@localhost:8080", "without user info"),
        ("http://localhost:8080/api", "without user info"),
        ("http://localhost:8080?x=1", "without user info"),
    ],
)
def test_parse_address_rejects(spec: str, message: str) -> None:
    with pytest.raises(AddressError, match=message):
        parse_address(spec)


def test_address_formatting() -> None:
    unix = UnixAddress(Path("/tmp/x.sock"))
    http = HttpAddress("localhost", 18765)
    assert str(unix) == "unix:///tmp/x.sock"
    assert unix.transport == "unix"
    assert str(http) == "http://localhost:18765"
    assert http.transport == "http"


def test_endpoint_paths_quote_flow_ids() -> None:
    assert flow_path("abc") == f"{API_PREFIX}/flows/abc"
    assert request_body_path("a/b") == f"{API_PREFIX}/flows/a%2Fb/request/body"
    assert response_body_path("a b") == f"{API_PREFIX}/flows/a%20b/response/body"
