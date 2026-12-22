"""End-to-end: the addon inside a real mitmdump, driven with httpx2 and the CLI.

mitmdump is the plainest frontend; the tui and mitmweb tests reuse the same
addon and only differ in what surrounds it.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
import socket
import stat
import subprocess
import time

import pytest

from mitmproxy_cli.models import ApiAddressView
from mitmproxy_cli.models import FlowDetail
from mitmproxy_cli.models import FlowList
from mitmproxy_cli.models import StatusView
from tests import mitmproxy_driver as driver
from tests.origin import OriginServer


@pytest.fixture
def mitmdump(tmp_path: Path) -> Iterator[driver.MitmproxyProcess]:
    # --ssl-insecure: the https test uses a self-signed origin certificate.
    process = driver.MitmproxyProcess(
        "mitmdump",
        agent_api=f"unix://{tmp_path / 'mitmproxy.sock'}",
        proxy_port=driver.free_port(),
        confdir=tmp_path / "confdir",
        extra_args=["-q", "--ssl-insecure"],
    )
    process.wait_for_socket(tmp_path / "mitmproxy.sock")
    yield process
    process.wait_for_exit()


@pytest.fixture
def address(tmp_path: Path) -> str:
    return str(tmp_path / "mitmproxy.sock")


def test_http_traffic_is_readable_through_the_cli(
    mitmdump: driver.MitmproxyProcess, address: str
) -> None:
    status = driver.cli_model(StatusView, "status", address=address)
    assert status.api == ApiAddressView(transport="unix", path=address, host=None, port=None)
    assert status.flow_count == 0
    assert [p.listen for p in status.proxy] == [[f"127.0.0.1:{mitmdump.proxy_port}"]]
    assert status.pid == mitmdump.pid

    with OriginServer() as origin:
        for path in ("/json", "/bin", "/gzip", "/gbk"):
            result = driver.http_request(
                "GET", f"{origin.url}{path}", proxy_port=mitmdump.proxy_port
            )
            assert result.status_code == 200, result.text
        result = driver.http_request(
            "POST",
            f"{origin.url}/echo",
            proxy_port=mitmdump.proxy_port,
            content=b'{"name": "x"}',
            headers={"Content-Type": "application/json"},
        )
        assert result.status_code == 201, result.text

    listing = driver.cli_model(FlowList, "flows", "list", address=address)
    assert listing.total == 5
    requests = [f.request for f in listing.flows]
    responses = [f.response for f in listing.flows]
    assert all(r is not None for r in requests)
    assert [r.path for r in requests if r is not None] == [
        "/json",
        "/bin",
        "/gzip",
        "/gbk",
        "/echo",
    ]
    assert [s.status_code for s in responses[:4] if s is not None] == [200, 200, 200, 200]
    assert responses[4] is not None and responses[4].status_code == 201

    binary = listing.flows[1]
    assert binary.response is not None
    assert binary.response.body_size == 1024

    detail = driver.cli_model(FlowDetail, "flow", "show", binary.id, address=address)
    assert detail.response is not None
    body = detail.response.body
    assert body.binary
    assert body.encoding == "base64"
    assert body.size == 1024

    # Bodies come back out as bytes, in every wire format.
    code, out, err = driver.cli("flow", "body", binary.id, address=address)
    assert (code, err) == (0, "")
    assert out.encode("utf-8", "surrogateescape") == bytes(range(256)) * 4

    code, out, _ = driver.cli(
        "flow", "body", binary.id, "--part", "request", "--format", "raw", address=address
    )
    assert (code, out) == (0, "")  # a GET has no request body

    gbk = listing.flows[3]
    code, out, _ = driver.cli("flow", "body", gbk.id, "--format", "text", address=address)
    assert code == 0
    assert out == "中文内容" * 8

    filtered = driver.cli_model(FlowList, "flows", "list", "--filter", "~m POST", address=address)
    assert filtered.total == 1
    first = filtered.flows[0]
    assert first.request is not None
    assert first.request.method == "POST"

    code, text, _ = driver.cli("--output", "text", "flows", "list", address=address)
    assert "# 5 of 5 flows" in text


def _self_signed_cert(tmp_path: Path) -> tuple[Path, Path]:
    cert, key = tmp_path / "origin-cert.pem", tmp_path / "origin-key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return cert, key


def test_https_traffic_is_intercepted_with_the_temporary_ca(
    mitmdump: driver.MitmproxyProcess, tmp_path: Path, address: str
) -> None:
    # mitmproxy generates its CA in the temporary confdir at startup; the client trusts it
    # (plus the origin's own self-signed certificate) and gets full interception.
    deadline = time.monotonic() + 10
    while not mitmdump.ca_cert().exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    assert mitmdump.ca_cert().exists()

    origin_cert, origin_key = _self_signed_cert(tmp_path)
    trust = tmp_path / "trust.pem"  # both the proxy CA and the origin's own certificate
    trust.write_text(mitmdump.ca_cert().read_text() + origin_cert.read_text())

    with OriginServer(cert=origin_cert, key=origin_key) as origin:
        assert origin.url.startswith("https://")
        result = driver.http_request(
            "GET", f"{origin.url}/json", proxy_port=mitmdump.proxy_port, verify=trust
        )
        assert result.status_code == 200, result.text

    listing = driver.cli_model(FlowList, "flows", "list", address=address)
    assert listing.total == 1
    flow = listing.flows[0]
    assert flow.request is not None
    assert flow.request.url == f"{origin.url}/json"
    assert flow.tls

    detail = driver.cli_model(FlowDetail, "flow", "show", flow.id, address=address)
    assert detail.response is not None
    assert detail.response.body.value == '{"hello": "world"}'
    assert detail.client_conn.tls
    assert detail.client_conn.tls_version
    assert detail.server_conn.tls
    assert detail.server_conn.tls_version
    assert detail.server_conn.sni == "127.0.0.1"


def test_socket_permissions_are_private(mitmdump: driver.MitmproxyProcess, address: str) -> None:
    assert stat.S_IMODE(Path(address).stat().st_mode) == 0o600


def test_socket_is_removed_on_shutdown(tmp_path: Path) -> None:
    socket_path = tmp_path / "mitmproxy.sock"
    process = driver.MitmproxyProcess(
        "mitmdump",
        agent_api=f"unix://{socket_path}",
        proxy_port=driver.free_port(),
        confdir=tmp_path / "confdir",
    )
    process.wait_for_socket(socket_path)
    output = process.wait_for_exit()
    assert not socket_path.exists()
    assert "agent API listening on" in output


def test_disabled_api_starts_nothing(tmp_path: Path) -> None:
    socket_path = tmp_path / "mitmproxy.sock"
    process = driver.MitmproxyProcess(
        "mitmdump",
        agent_api="off",
        proxy_port=driver.free_port(),
        confdir=tmp_path / "confdir",
    )
    try:
        time.sleep(2.0)  # give it time to (not) create anything
        assert not socket_path.exists()

        code, _, err = driver.cli("status", address=str(socket_path))
        assert code == 3  # connection error: nothing is listening
        assert "connection_error" in err
    finally:
        output = process.wait_for_exit()
    assert "agent API disabled" in output


def test_second_instance_refuses_the_same_socket(tmp_path: Path) -> None:
    socket_path = tmp_path / "mitmproxy.sock"
    first = driver.MitmproxyProcess(
        "mitmdump",
        agent_api=f"unix://{socket_path}",
        proxy_port=driver.free_port(),
        confdir=tmp_path / "confdir",
        extra_args=["-q"],
    )
    try:
        # The first instance owns the socket before the second one even starts;
        # only then can the refusal be relied upon.
        first.wait_for_socket(socket_path)
        second = driver.MitmproxyProcess(
            "mitmdump",
            agent_api=f"unix://{socket_path}",
            proxy_port=driver.free_port(),
            confdir=tmp_path / "confdir-2",
            extra_args=["-q"],
        )
        try:
            deadline = time.monotonic() + 10
            while second.poll() is None and time.monotonic() < deadline:
                time.sleep(0.1)
            assert second.poll() == 1
            assert "already served by another process" in second.collect_output()
        finally:
            if second.poll() is None:
                second.kill()
    finally:
        first.wait_for_exit()


def _wait_for_http_port(port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"http agent API on port {port} did not come up")


def test_http_transport_requires_and_delivers_a_token(tmp_path: Path) -> None:
    """HTTP without a configured token generates one and logs it; the CLI
    reading that log gets full access, anything else gets 401 / exit 8."""
    port = driver.free_port()
    proxy_port = driver.free_port()
    process = driver.MitmproxyProcess(
        "mitmdump",
        agent_api=f"http://127.0.0.1:{port}",
        proxy_port=proxy_port,
        confdir=tmp_path / "confdir",
        # No -q: mitmproxy -q silences even ALERT-level log records, so the
        # generated token would never be delivered (documented in the README).
        capture=True,
    )
    try:
        _wait_for_http_port(port)
        address = f"http://127.0.0.1:{port}"

        code, _, err = driver.cli("status", address=address)
        assert code == 8
        assert "unauthorized" in err

        deadline = time.monotonic() + 10
        token = None
        while time.monotonic() < deadline:
            for line in process.captured or []:
                if "MITMPROXY_CLI_TOKEN=" in line:
                    token = line.split("MITMPROXY_CLI_TOKEN=", 1)[1].strip()
                    break
            if token:
                break
            time.sleep(0.1)
        assert token, f"no token in the mitmdump log:\n{process.collect_output()}"

        with OriginServer() as origin:
            result = driver.http_request("GET", f"{origin.url}/json", proxy_port=proxy_port)
            assert result.status_code == 200, result.text

        status = driver.cli_model(StatusView, "status", address=address, token=token)
        assert status.api == ApiAddressView(
            transport="http", path=None, host="127.0.0.1", port=port
        )
        assert status.flow_count == 1
    finally:
        process.wait_for_exit()


def test_http_transport_with_a_configured_token(tmp_path: Path) -> None:
    port = driver.free_port()
    proxy_port = driver.free_port()
    process = driver.MitmproxyProcess(
        "mitmdump",
        agent_api=f"http://127.0.0.1:{port}",
        proxy_port=proxy_port,
        confdir=tmp_path / "confdir",
        extra_args=["-q", "--set", "agent_api_token=configured-psk"],
    )
    try:
        _wait_for_http_port(port)
        address = f"http://127.0.0.1:{port}"

        # The configured token works and is not logged as generated.
        status = driver.cli_model(StatusView, "status", address=address, token="configured-psk")
        assert status.api is not None and status.api.port == port

        # Wrong or missing tokens are refused.
        assert driver.cli("status", address=address)[0] == 8
        assert driver.cli("status", address=address, token="wrong")[0] == 8
    finally:
        process.wait_for_exit()


def test_unix_socket_token_is_optional(tmp_path: Path) -> None:
    """A unix socket serves without a token, and enforces one when configured."""
    socket_path = tmp_path / "mitmproxy.sock"
    process = driver.MitmproxyProcess(
        "mitmdump",
        agent_api=f"unix://{socket_path}",
        proxy_port=driver.free_port(),
        confdir=tmp_path / "confdir",
        extra_args=["-q", "--set", "agent_api_token=sock-psk"],
    )
    try:
        process.wait_for_socket(socket_path)
        address = str(socket_path)

        assert driver.cli("status", address=address)[0] == 8
        status = driver.cli_model(StatusView, "status", address=address, token="sock-psk")
        assert status.pid == process.pid

        # And without any token configured, the socket stays open as before.
        plain = driver.MitmproxyProcess(
            "mitmdump",
            agent_api=f"unix://{tmp_path / 'plain.sock'}",
            proxy_port=driver.free_port(),
            confdir=tmp_path / "confdir-2",
            extra_args=["-q"],
        )
        try:
            plain.wait_for_socket(tmp_path / "plain.sock")
            plain_status = driver.cli_model(
                StatusView, "status", address=str(tmp_path / "plain.sock")
            )
            assert plain_status.pid == plain.pid
        finally:
            plain.wait_for_exit()
    finally:
        process.wait_for_exit()


def test_status_with_default_listen_host(tmp_path: Path) -> None:
    """No --listen-host: mitmproxy binds wildcards, whose addresses carry IPv6
    4-tuples at runtime. `status` must not fall over on them."""
    socket_path = tmp_path / "mitmproxy.sock"
    process = driver.MitmproxyProcess(
        "mitmdump",
        agent_api=f"unix://{socket_path}",
        proxy_port=driver.free_port(),
        confdir=tmp_path / "confdir",
        extra_args=["-q"],
        listen_host=None,
    )
    try:
        process.wait_for_socket(socket_path)
        status = driver.cli_model(StatusView, "status", address=str(socket_path))
        assert status.proxy
        for server in status.proxy:
            for listen in server.listen:
                host, _, port = listen.rpartition(":")
                assert port.isdigit()
                assert host
    finally:
        process.wait_for_exit()


def test_ipv6_peer_flow_show(tmp_path: Path) -> None:
    """An IPv6 (4-tuple) peer address must survive the whole read path."""
    socket_path = tmp_path / "mitmproxy.sock"
    process = driver.MitmproxyProcess(
        "mitmdump",
        agent_api=f"unix://{socket_path}",
        proxy_port=driver.free_port(),
        confdir=tmp_path / "confdir",
        extra_args=["-q"],
    )
    try:
        process.wait_for_socket(socket_path)
        with OriginServer(host="::1") as origin:
            assert origin.url.startswith("http://[::1]:")
            # httpx2 drops the brackets around IPv6 literals in the absolute-form
            # request line it sends to a proxy; a hand-written spec-correct one does not.
            assert driver.raw_proxy_get(origin.url, process.proxy_port) == 200

        listing = driver.cli_model(FlowList, "flows", "list", address=str(socket_path))
        assert listing.total == 1
        flow = listing.flows[0]
        assert flow.request is not None
        # mitmproxy's own Request.url formatting does not bracket IPv6 hosts.
        assert flow.request.url == f"http://::1:{origin.port}/"
        assert flow.request.host == "::1"
        # The client reaches the proxy over IPv4 loopback; the proxy reaches the origin over IPv6.
        assert flow.server is not None and flow.server.startswith("[::1]:")

        detail = driver.cli_model(FlowDetail, "flow", "show", flow.id, address=str(socket_path))
        assert detail.server_conn.peername is not None
        assert detail.server_conn.peername.startswith("[::1]:")
        assert detail.server_conn.peername.count(":") >= 2  # bracketed, not a plain host
        assert detail.model_dump_json()
    finally:
        process.wait_for_exit()


def test_stale_socket_of_a_crashed_process_is_replaced(tmp_path: Path) -> None:
    socket_path = tmp_path / "mitmproxy.sock"
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(socket_path))
    stale.close()  # the socket file stays behind, as after a crash

    process = driver.MitmproxyProcess(
        "mitmdump",
        agent_api=f"unix://{socket_path}",
        proxy_port=driver.free_port(),
        confdir=tmp_path / "confdir",
        extra_args=["-q"],
    )
    try:
        process.wait_for_socket(socket_path)
        status = driver.cli_model(StatusView, "status", address=str(socket_path))
        assert status.pid == process.pid
    finally:
        process.wait_for_exit()
