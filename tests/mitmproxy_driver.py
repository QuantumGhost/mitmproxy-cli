"""Helpers for driving real mitmproxy processes and the CLI in tests."""

from __future__ import annotations

from collections.abc import Mapping
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
from ssl import SSLContext
import subprocess
import sys
import threading
import time
from typing import TypeVar
from urllib.parse import urlsplit

import httpx2

from mitmproxy_cli.cli.main import main as cli_main
from mitmproxy_cli.models import ApiModel

ROOT = Path(__file__).resolve().parent.parent
VENV_BIN = Path(sys.executable).parent  # keep the venv symlink, do not resolve it
ADDON_PATH = ROOT / "src" / "mitmproxy_cli" / "addon.py"
STARTUP_TIMEOUT = 15.0


def clean_environment(**overrides: str) -> dict[str, str]:
    """The test process environment, without proxy settings that would distort results."""
    env = {key: value for key, value in os.environ.items() if "_proxy" not in key.lower()}
    env.update(overrides)
    return env


def free_port() -> int:
    """A TCP port the OS is currently not handing out."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class MitmproxyProcess:
    """A mitmproxy frontend (mitmdump, mitmweb, mitmproxy) with the addon loaded.

    Takes care of the temporary confdir and of shutting the process down again,
    whatever the test did to it.
    """

    def __init__(
        self,
        frontend: str,
        *,
        agent_api: str,
        proxy_port: int,
        confdir: Path,
        extra_args: list[str] | None = None,
        env: Mapping[str, str] | None = None,
        with_pty: bool = False,
        listen_host: str | None = "127.0.0.1",
        capture: bool = False,
    ) -> None:
        self.confdir = confdir
        self.agent_api = agent_api
        self.proxy_port = proxy_port
        args: list[str] = [
            str(VENV_BIN / frontend),
            "-s",
            str(ADDON_PATH),
            "--set",
            f"confdir={confdir}",
            "--set",
            f"agent_api={agent_api}",
            "--set",
            f"listen_port={proxy_port}",
        ]
        if listen_host is not None:
            args += ["--listen-host", listen_host]
        args += list(extra_args or [])
        self.pty_master: int | None = None
        self._process: subprocess.Popen[str]
        # With capture, a reader thread collects the process log as it is written,
        # so tests can watch it while the process runs (e.g. for a generated token).
        self.captured: list[str] | None = [] if capture else None
        if with_pty:
            import fcntl
            import pty
            import struct
            import termios

            self.pty_master, slave = pty.openpty()
            # A real terminal size; urwid refuses to start on a 0x0 pty.
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
            self._process = subprocess.Popen(
                args,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                text=True,
                env=dict(env or clean_environment(TERM="xterm-256color")),
                close_fds=True,
            )
            os.close(slave)
        else:
            child_env = dict(env or clean_environment())
            if capture:
                # The child's stdout is a pipe: without unbuffered mode, mitmproxy's
                # log lines would sit in the child's block buffer until it exits.
                child_env["PYTHONUNBUFFERED"] = "1"
            self._process = subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=child_env,
            )
            if self.captured is not None:
                threading.Thread(target=self._drain, daemon=True).start()

    def _drain(self) -> None:
        stdout = self._process.stdout
        if stdout is None or self.captured is None:
            return
        try:
            for line in stdout:
                self.captured.append(line)
        except (OSError, ValueError):
            pass

    @property
    def pid(self) -> int:
        return self._process.pid

    def poll(self) -> int | None:
        """The process exit code, or None while it is still running."""
        return self._process.poll()

    def kill(self) -> None:
        self._process.kill()
        self._process.wait(timeout=10)

    def ca_cert(self) -> Path:
        """The temporary CA mitmproxy generates in the test confdir."""
        return self.confdir / "mitmproxy-ca-cert.pem"

    def wait_for_socket(self, path: Path, timeout: float = STARTUP_TIMEOUT) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._process.poll() is not None:
                raise AssertionError(f"mitmproxy exited early:\n{self.collect_output()}")
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.settimeout(0.2)
            try:
                probe.connect(str(path))
            except OSError:
                pass
            else:
                probe.close()
                return
            finally:
                probe.close()
            time.sleep(0.05)
        raise AssertionError(f"agent socket {path} did not come up within {timeout:g}s")

    def wait_for_exit(self, timeout: float = STARTUP_TIMEOUT) -> str:
        """Stop the process and return its combined output."""
        if self.pty_master is None:
            self._process.send_signal(signal.SIGINT)
        try:
            self._process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait(timeout=timeout)
        output = self.collect_output()
        if self.pty_master is not None:
            os.close(self.pty_master)
        shutil.rmtree(self.confdir, ignore_errors=True)
        return output

    def collect_output(self) -> str:
        if self.captured is not None:
            return "".join(self.captured)
        if self._process.stdout is None:
            return ""
        try:
            return self._process.stdout.read() or ""
        except (OSError, ValueError):
            return ""

    def write_pty(self, data: bytes) -> None:
        assert self.pty_master is not None
        os.write(self.pty_master, data)


def http_request(
    method: str,
    url: str,
    *,
    proxy_port: int,
    verify: Path | bool = True,
    content: bytes | None = None,
    headers: Mapping[str, str] | None = None,
) -> httpx2.Response:
    """Drive one request through the proxy the way an external client would.

    ``verify`` is the CA store the client trusts: mitmproxy's temporary confdir
    CA (plus the origin's own certificate for self-signed origins), so HTTPS is
    verified end to end instead of being switched off.
    """
    # A CA bundle becomes its own trust store; httpx2 deprecates verify=<str>.
    ca_store: SSLContext | bool = (
        ssl.create_default_context(cafile=str(verify)) if isinstance(verify, Path) else verify
    )
    with httpx2.Client(
        proxy=f"http://127.0.0.1:{proxy_port}", verify=ca_store, timeout=30
    ) as client:
        return client.request(method, url, content=content, headers=headers)


def raw_proxy_get(url: str, proxy_port: int) -> int:
    """One HTTP GET through the proxy, written by hand on a raw socket.

    httpx2 mangles IPv6 literal hosts in the absolute-form request line it sends
    to a proxy (no brackets), so IPv6 origins need a spec-correct client.
    """
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    port = parsed.port or 80
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    target = f"{parsed.scheme}://{authority}{parsed.path or '/'}"
    request = (f"GET {target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n").encode()
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=10) as sock:
        sock.sendall(request)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    status_line = b"".join(chunks).split(b"\r\n", 1)[0]
    return int(status_line.split()[1])


def cli(*args: str, address: str | None = None, token: str | None = None) -> tuple[int, str, str]:
    """Run the real CLI entry point as a subprocess would."""
    import io

    old_stdout, old_stderr = sys.stdout, sys.stderr
    raw = io.BytesIO()
    out_wrapper = io.TextIOWrapper(raw, encoding="utf-8")
    err_buffer = io.StringIO()
    argv = list(args)
    if address is not None:
        argv = _address_args(address) + argv
    if token is not None:
        # --token is a global option: it goes before the subcommand.
        argv = ["--token", token, *argv]
    sys.stdout, sys.stderr = out_wrapper, err_buffer
    try:
        code = cli_main(argv)
    finally:
        out_wrapper.flush()
        sys.stdout, sys.stderr = old_stdout, old_stderr
    # surrogateescape keeps binary output intact for the tests that check bytes.
    return code, raw.getvalue().decode("utf-8", "surrogateescape"), err_buffer.getvalue()


def _address_args(address: str) -> list[str]:
    if address.startswith("http://"):
        return ["--url", address]
    return ["--socket", address]


ParsedModel = TypeVar("ParsedModel", bound=ApiModel)


def cli_model[ParsedModel: ApiModel](
    model: type[ParsedModel], *args: str, address: str | None = None, token: str | None = None
) -> ParsedModel:
    """Run a CLI command and parse its JSON output as one of the API models."""
    code, out, err = cli(*args, address=address, token=token)
    assert code == 0, f"cli {args} failed: {err}"
    return model.model_validate_json(out)
