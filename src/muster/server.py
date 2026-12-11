"""The local page.

A security tool that opens a web server has to be careful about it. This one:

- listens on 127.0.0.1 only, on a port the system picks;
- needs a random token, made new at every start, before it shows anything;
- answers only when the Host header names this machine and this port, which stops DNS rebinding;
- answers GET and HEAD only, and has no action that changes anything;
- sends a content security policy that allows no script and no outside load.

Reading a machine can take a while, so the reading runs on its own thread. Until it is done the page
shows how far it has got and reloads itself each second, by a plain refresh tag, still with no script.
"""

from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable
from urllib.parse import parse_qs, urlsplit

from .model import Report
from .page import CSP, render_html, render_wait

COOKIE = "muster"
_CACHE_SECONDS = 3.0
_GRACE_SECONDS = 0.3   # a reading this quick is shown at once, with no waiting page in between


class ScanFailed(Exception):
    """The reading raised. The message is the exception's type name only, never its text."""


class _Handler(BaseHTTPRequestHandler):
    server_version = "muster"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, *args) -> None:  # the terminal stays quiet
        return

    def _send(self, status: int, body: bytes = b"", ctype: str = "text/plain; charset=utf-8",
              extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        headers = {
            "Content-Type": ctype, "Content-Length": str(len(body)), "Cache-Control": "no-store",
            "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin",
            "Cross-Origin-Opener-Policy": "same-origin", "Connection": "close",
        }
        headers.update(extra or {})
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _host_ok(self) -> bool:
        port = self.server.server_address[1]
        return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _authorised(self, query: dict[str, list[str]]) -> tuple[bool, bool]:
        """(allowed, came by the token in the address)."""
        token: str = self.server.token  # type: ignore[attr-defined]
        given = (query.get("t") or [""])[0]
        if given and hmac.compare_digest(given.encode(), token.encode()):
            return True, True
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:  # noqa: BLE001 - a malformed cookie is just no cookie
            return False, False
        morsel = cookie.get(COOKIE)
        return bool(morsel and hmac.compare_digest(morsel.value.encode(), token.encode())), False

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            return self._send(HTTPStatus.MISDIRECTED_REQUEST, b"muster answers only as 127.0.0.1 or localhost.\n")
        url = urlsplit(self.path)
        allowed, by_token = self._authorised(parse_qs(url.query))
        if not allowed:
            return self._send(HTTPStatus.FORBIDDEN, b"Open the address muster printed in your terminal.\n")
        if by_token:
            # Move the token out of the address bar and into a cookie this page alone can use.
            token: str = self.server.token  # type: ignore[attr-defined]
            return self._send(HTTPStatus.SEE_OTHER, extra={
                "Location": url.path or "/",
                "Set-Cookie": f"{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/"})
        if url.path == "/":
            try:
                report = self.server.report(wait=_GRACE_SECONDS)  # type: ignore[attr-defined]
            except ScanFailed as exc:
                return self._send(HTTPStatus.INTERNAL_SERVER_ERROR, f"muster could not read this machine: {exc}\n".encode())
            if report is None:
                page = render_wait(*self.server.progress())  # type: ignore[attr-defined]
                return self._send(HTTPStatus.OK, page.encode("utf-8"), "text/html; charset=utf-8")
            return self._send(HTTPStatus.OK, render_html(report, live=True).encode("utf-8"), "text/html; charset=utf-8")
        if url.path == "/report.json":
            try:
                report = self.server.report()  # type: ignore[attr-defined]
            except ScanFailed as exc:
                return self._send(HTTPStatus.INTERNAL_SERVER_ERROR, f"muster could not read this machine: {exc}\n".encode())
            return self._send(HTTPStatus.OK, (json.dumps(report.to_dict(), indent=2) + "\n").encode("utf-8"),
                              "application/json; charset=utf-8")
        return self._send(HTTPStatus.NOT_FOUND, b"Not found.\n")

    do_HEAD = do_GET  # noqa: N815

    def _refuse(self) -> None:
        self._send(HTTPStatus.METHOD_NOT_ALLOWED, b"muster is read-only.\n", extra={"Allow": "GET, HEAD"})

    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse  # noqa: N815


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, scan: Callable[..., Report], port: int = 0):
        """`scan` takes one argument, a progress listener `(text, done, total)`, and returns the report."""
        super().__init__(("127.0.0.1", port), _Handler)
        self.token = secrets.token_urlsafe(32)
        self._scan = scan
        self._lock = threading.Lock()
        self._report: Report | None = None
        self._read_at = 0.0
        self._unseen = False          # a finished reading nobody has been shown yet is never thrown away
        self._thread: threading.Thread | None = None
        self._failure: str | None = None
        self._step: tuple[str, int, int] = ("", 0, 1)
        self._began = 0.0

    def _note(self, text: str, done: int, total: int) -> None:
        self._step = (text, done, total)

    def _work(self) -> None:
        try:
            report = self._scan(self._note)
        except Exception as exc:  # noqa: BLE001 - shown to the user as a type name; the text could hold a path
            with self._lock:
                self._failure = type(exc).__name__
            return
        with self._lock:
            self._report, self._read_at, self._unseen = report, time.monotonic(), True

    def start_reading(self) -> threading.Thread:
        """Begin a reading unless one is under way. Returns its thread."""
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._failure = None
                self._step = ("", 0, 1)
                self._began = time.monotonic()
                self._thread = threading.Thread(target=self._work, name="muster-reading", daemon=True)
                self._thread.start()
            return self._thread

    def _current(self) -> Report | None:
        with self._lock:
            if self._failure is not None and (self._thread is None or not self._thread.is_alive()):
                failure, self._failure = self._failure, None
                raise ScanFailed(failure)
            fresh = self._report is not None and (self._unseen or time.monotonic() - self._read_at <= _CACHE_SECONDS)
            if fresh:
                self._unseen = False
                return self._report
            return None

    def report(self, wait: float | None = None) -> Report | None:
        """The report, read again when the last one is more than a few seconds old.

        With `wait` set, give up after that many seconds and return None; the reading carries on.
        """
        report = self._current()
        if report is not None:
            return report
        self.start_reading().join(wait)
        return self._current()

    def progress(self) -> tuple[str, int, int, float]:
        text, done, total = self._step
        return text, done, total, max(0.0, time.monotonic() - self._began)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/?t={self.token}"
