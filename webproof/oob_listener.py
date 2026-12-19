"""OOB (Out-of-Band) listener cho blind injection verification.

Chạy HTTP server nhỏ, lắng nghe callback có chứa token/nonce.
Verifier gửi payload chứa URL listener → target gọi lại → listener ghi nhận.
"""

from __future__ import annotations

import logging
import socket
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

logger = logging.getLogger("webproof.oob_listener")


class _CallbackHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        self._record()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        self._record()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def _record(self):
        parsed = urlparse(self.path)
        path_parts = parsed.path.strip("/").split("/")
        query = parse_qs(parsed.query)
        for part in path_parts:
            if part.startswith("WPOOB_"):
                self.server.received_tokens.add(part)  # type: ignore[attr-defined]
                logger.info("OOB callback token from path: %s", part)
        for values in query.values():
            for value in values:
                if value.startswith("WPOOB_"):
                    self.server.received_tokens.add(value)  # type: ignore[attr-defined]
                    logger.info("OOB callback token from query: %s", value)

    def log_message(self, format, *args):
        logger.debug(format, *args)


class OOBListener:
    """OOB HTTP listener chạy trong background thread."""

    def __init__(self, host: str = "0.0.0.0", port: int = 9999,
                 advertise_host: str | None = None):
        self.host = host
        self.port = port
        # Địa chỉ target gọi callback về. Khác host bind khi chạy Docker:
        # bind 0.0.0.0 nhưng target phải gọi tên service (vd "webproof").
        self.advertise_host = advertise_host or ("127.0.0.1" if host == "0.0.0.0" else host)
        self._server: HTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.advertise_host}:{self.port}"

    @property
    def received_tokens(self) -> set[str]:
        if self._server is None:
            return set()
        return self._server.received_tokens  # type: ignore[attr-defined]

    def start(self) -> None:
        for port in (self.port, self.port + 1, self.port + 2, 0):
            try:
                srv = HTTPServer((self.host, port), _CallbackHandler)
                srv.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                break
            except OSError:
                if port == 0:
                    raise
                logger.warning("OOB port %d busy, thử port khác", port)
                continue
        self.port = srv.server_address[1]
        srv.received_tokens = set()  # type: ignore[attr-defined]
        self._server = srv
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        logger.info("OOB listener started on %s:%d", self.host, self.port)

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server = None
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None
        logger.info("OOB listener stopped")

    def has_token(self, token: str) -> bool:
        return token in self.received_tokens

    def clear(self) -> None:
        if self._server:
            self._server.received_tokens.clear()  # type: ignore[attr-defined]

    def generate_callback_url(self, token: str) -> str:
        return f"{self.base_url}/callback/{token}"

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()
