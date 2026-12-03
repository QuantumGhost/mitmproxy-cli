"""A local HTTP origin server the proxy integration tests can talk to."""

from __future__ import annotations

import gzip
from http.server import BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import socket
import threading


class OriginHandler(BaseHTTPRequestHandler):
    """Serves a few deterministic payloads, as an external website would."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra: list[tuple[str, str]] | None = None,
    ) -> None:
        if extra is None:
            extra = []
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/json":
            self._send(200, json.dumps({"hello": "world"}).encode(), "application/json")
        elif self.path == "/bin":
            self._send(200, bytes(range(256)) * 4, "application/octet-stream")
        elif self.path == "/gzip":
            self._send(
                200,
                gzip.compress(b"compressed text " * 8),
                "text/plain",
                [("Content-Encoding", "gzip")],
            )
        elif self.path == "/gbk":
            # Repeated enough that charset detection has something to work with;
            # the Content-Type deliberately does not declare a charset.
            self._send(200, ("中文内容" * 8).encode("gb18030"), "text/plain")
        elif self.path == "/missing":
            self._send(404, b"nope", "text/plain")
        else:
            self._send(200, b"<html><body>hi</body></html>", "text/html")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self._send(201, b"echo:" + body, self.headers.get("Content-Type", "text/plain"))


class _IPv6HTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with the IPv6 address family, for `host="::1"`."""

    address_family = socket.AF_INET6


class OriginServer:
    """An origin server on an OS-chosen loopback port, running in a thread.

    With ``cert`` and ``key`` it speaks HTTPS with a self-signed certificate,
    which lets integration tests exercise TLS interception without the internet.
    """

    def __init__(
        self, cert: Path | None = None, key: Path | None = None, host: str = "127.0.0.1"
    ) -> None:
        self._host = host
        server_cls = _IPv6HTTPServer if ":" in host else ThreadingHTTPServer
        self._httpd = server_cls((host, 0), OriginHandler)
        if cert is not None and key is not None:
            import ssl

            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=str(cert), keyfile=str(key))
            self._httpd.socket = context.wrap_socket(self._httpd.socket, server_side=True)
        self._scheme = "https" if cert is not None else "http"
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="origin-server", daemon=True
        )

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def url(self) -> str:
        host = f"[{self._host}]" if ":" in self._host else self._host
        return f"{self._scheme}://{host}:{self.port}"

    def __enter__(self) -> OriginServer:
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=10)
