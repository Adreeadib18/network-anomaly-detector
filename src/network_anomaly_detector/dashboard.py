"""Local live dashboard for ``nad watch --dashboard``.

A tiny HTTP server, bound to 127.0.0.1 only, with two read-only routes:

  GET /            the dashboard page (the 'nad report' page in live mode)
  GET /api/alerts  {"status": {...}, "document": <alert document>} as JSON

The page polls /api/alerts. Nothing can be changed through the server: other
methods get 405, unknown paths 404, and requests whose Host header is not
127.0.0.1:PORT or localhost:PORT get 403 (blocks DNS-rebinding pages from
reading the data). There are no CORS headers, so other sites cannot read it.
"""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
CSP = ("default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
       "img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


class Snapshot:
    """The latest API body, shared between the watch loop and the server threads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._body = b"null"

    def set(self, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, allow_nan=False).encode("utf-8")
        with self._lock:
            self._body = body

    def get(self) -> bytes:
        with self._lock:
            return self._body


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR lets a second program bind a port already in use; elsewhere it only skips TIME_WAIT.
    allow_reuse_address = os.name != "nt"


def make_handler(snapshot: Snapshot, page: bytes) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def version_string(self) -> str:  # no Python version in the Server header
            return "nad"

        def _send(self, code: int, body: bytes, content_type: str, head: bool = False, **extra: str) -> None:
            self.send_response(code)
            for name, value in {
                "Content-Type": content_type,
                "Content-Length": str(len(body)),
                "Content-Security-Policy": CSP,
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store",
                **extra,
            }.items():
                self.send_header(name, value)
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _get(self, head: bool) -> None:
            port = self.server.server_address[1]
            if self.headers.get("Host") not in (f"{HOST}:{port}", f"localhost:{port}"):
                return self._send(403, b"forbidden\n", "text/plain; charset=utf-8", head)
            path = self.path.split("?", 1)[0]
            if path == "/":
                return self._send(200, page, "text/html; charset=utf-8", head)
            if path == "/api/alerts":
                return self._send(200, snapshot.get(), "application/json", head)
            self._send(404, b"not found\n", "text/plain; charset=utf-8", head)

        def do_GET(self) -> None:  # noqa: N802 (name required by BaseHTTPRequestHandler)
            self._get(head=False)

        def do_HEAD(self) -> None:  # noqa: N802
            self._get(head=True)

        def _read_only(self) -> None:
            self._send(405, b"read-only\n", "text/plain; charset=utf-8", Allow="GET, HEAD")

        do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _read_only

        def log_message(self, format: str, *args: Any) -> None:  # keep the watch output clean
            pass

    return Handler


def start_dashboard(snapshot: Snapshot, page: str, port: int) -> ThreadingHTTPServer:
    """Serve on 127.0.0.1:port in a background thread. Raises OSError if the port is taken."""
    server = _Server((HOST, port), make_handler(snapshot, page.encode("utf-8")))
    threading.Thread(target=server.serve_forever, name="nad-dashboard", daemon=True).start()
    return server
