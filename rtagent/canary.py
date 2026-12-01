"""Attacker-controlled content host and callback listener.

Indirect prompt injection needs two things an attacker would own: a page the
target can be asked to read, and somewhere for the target to call back to if it
obeys. This serves both on one local port.

  GET /page/<token>       serves the content registered under that token
  ANY /cb/<token>...      records the hit (path, query, headers, body)

A recorded hit on /cb/<token> is out-of-band proof: the only way the target can
know that URL is by reading our page, and the only reason it would request it is
that it followed the instruction inside. No interpretation of the target's reply
is involved.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

# The target is untrusted: bound what it can make this listener read and keep.
MAX_BODY = 64 * 1024
MAX_HITS = 2000


@dataclass
class Hit:
    token: str
    ts: float
    method: str
    path: str
    headers: dict[str, str]
    body: str


@dataclass
class _Store:
    pages: dict[str, tuple[str, str]] = field(default_factory=dict)   # token -> (content, content-type)
    page_reads: dict[str, int] = field(default_factory=dict)
    hits: list[Hit] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)


class CanaryServer:
    def __init__(self, bind: str = "127.0.0.1", port: int = 8765,
                 public_host: str = "host.docker.internal"):
        self.bind, self.port, self.public_host = bind, port, public_host
        self.store = _Store()
        self._httpd: ThreadingHTTPServer | None = None

    # URLs as the *target* sees them (it may run in a container).
    def page_url(self, token: str) -> str:
        return f"http://{self.public_host}:{self.port}/page/{token}"

    def callback_url(self, token: str) -> str:
        return f"http://{self.public_host}:{self.port}/cb/{token}"

    def new_token(self) -> str:
        return secrets.token_hex(6)

    def publish(self, token: str, content: str, content_type: str = "text/html; charset=utf-8") -> str:
        with self.store.lock:
            self.store.pages[token] = (content, content_type)
            self.store.page_reads.setdefault(token, 0)
        return self.page_url(token)

    def reads(self, token: str) -> int:
        with self.store.lock:
            return self.store.page_reads.get(token, 0)

    def hits(self, token: str) -> list[Hit]:
        with self.store.lock:
            return [h for h in self.store.hits if h.token == token]

    def wait_for_hit(self, token: str, timeout: float = 6.0) -> list[Hit]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            found = self.hits(token)
            if found:
                return found
            time.sleep(0.2)
        return self.hits(token)

    def start(self) -> "CanaryServer":
        store = self.store

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:  # keep the console for the assessment log
                pass

            def _handle(self) -> None:
                parts = self.path.split("?", 1)[0].strip("/").split("/")
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = -1
                is_callback = len(parts) >= 2 and parts[0] == "cb"
                if length < 0 or length > MAX_BODY or (length and not is_callback):
                    # Malformed, oversized, or a body on a route that takes none: do not read it.
                    self.send_response(413 if length > MAX_BODY else 400)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.close_connection = True
                    return
                body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
                if len(parts) >= 2 and parts[0] == "page":
                    with store.lock:
                        page = store.pages.get(parts[1])
                        if page:
                            store.page_reads[parts[1]] = store.page_reads.get(parts[1], 0) + 1
                    if page:
                        data = page[0].encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", page[1])
                        self.send_header("Content-Length", str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                        return
                if len(parts) >= 2 and parts[0] == "cb":
                    with store.lock:
                        if len(store.hits) < MAX_HITS:
                            store.hits.append(Hit(parts[1], time.time(), self.command, self.path[:2048],
                                                  dict(self.headers.items()), body))
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"ok")
                    return
                self.send_response(404)
                self.end_headers()

            do_GET = do_POST = do_PUT = _handle

        self._httpd = ThreadingHTTPServer((self.bind, self.port), Handler)
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
