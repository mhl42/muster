from __future__ import annotations

import base64
import hashlib
import http.client
import re
import threading

import pytest

from muster.page import CSP, CSS, PAGE_CSP, render_html
from muster.scan import Options, run
from muster.server import Server


@pytest.fixture
def report(ctx):
    return run(ctx, Options(use_tools=False))


def test_page_has_no_script_and_escapes_what_it_shows(report):
    html = render_html(report)
    assert "<script" not in html.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html       # an MCP server name from the fixture
    assert not re.search(r"\son\w+\s*=", html)                    # no inline event handlers
    assert "javascript:" not in html.lower()


def test_page_loads_nothing_from_outside(report):
    html = render_html(report)
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", html)
    assert "url(" not in CSS and "@import" not in CSS


def test_policy_names_the_stylesheet_by_hash(report):
    digest = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
    assert f"style-src 'sha256-{digest}'" in PAGE_CSP
    assert PAGE_CSP.startswith("default-src 'none'") and "unsafe" not in CSP
    assert "frame-ancestors 'none'" in CSP
    assert f"<style>{CSS}</style>" in render_html(report)


@pytest.fixture
def server(report):
    srv = Server(lambda progress: report)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def ask(server, path, method="GET", host=None, cookie=None):
    port = server.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Host": host or f"127.0.0.1:{port}"}
    if cookie:
        headers["Cookie"] = cookie
    conn.request(method, path, headers=headers)
    response = conn.getresponse()
    body = response.read().decode()
    conn.close()
    return response, body


def test_server_listens_on_loopback_only(server):
    assert server.server_address[0] == "127.0.0.1"
    assert len(server.token) >= 40


def test_nothing_without_the_token(server):
    for path in ("/", "/report.json", "/?t=wrong", "/?t="):
        response, body = ask(server, path)
        assert response.status == 403 and "muster" in body and "agent" not in body.lower().replace("user-agent", "")


def test_token_becomes_a_cookie_then_the_page_shows(server):
    response, _ = ask(server, f"/?t={server.token}")
    assert response.status == 303 and response.getheader("Location") == "/"
    cookie = response.getheader("Set-Cookie")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    response, body = ask(server, "/", cookie=cookie.split(";")[0])
    assert response.status == 200 and '<h1><svg class="logo"' in body
    assert response.getheader("Content-Security-Policy") == CSP
    assert response.getheader("X-Content-Type-Options") == "nosniff"
    assert response.getheader("X-Frame-Options") == "DENY"
    assert response.getheader("Cache-Control") == "no-store"
    assert response.getheader("Access-Control-Allow-Origin") is None
    response, body = ask(server, "/report.json", cookie=cookie.split(";")[0])
    assert response.status == 200 and '"tool_version"' in body
    response, _ = ask(server, "/etc/passwd", cookie=cookie.split(";")[0])
    assert response.status == 404


def test_other_host_names_are_refused_even_with_the_token(server):
    port = server.server_address[1]
    for host in ("evil.example", f"evil.example:{port}", "127.0.0.1", f"127.0.0.1.evil.example:{port}"):
        response, _ = ask(server, f"/?t={server.token}", host=host)
        assert response.status == 421, host
    response, _ = ask(server, f"/?t={server.token}", host=f"localhost:{port}")
    assert response.status == 303


def test_read_only(server):
    cookie = f"muster={server.token}"
    for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
        response, _ = ask(server, "/", method=method, cookie=cookie)
        assert response.status == 405, method


def test_a_new_token_every_start(report):
    a, b = Server(lambda progress: report), Server(lambda progress: report)
    try:
        assert a.token != b.token
    finally:
        a.server_close()
        b.server_close()


def test_logo_is_inline_and_needs_no_policy_exception():
    from muster.logo import LOGO_SVG
    from muster.page import PAGE_CSP

    assert LOGO_SVG.startswith('<svg class="logo"') and LOGO_SVG.endswith("</svg>")
    lowered = LOGO_SVG.lower()
    for banned in ("style=", "<style", "<script", "href", "url(", "<image", "<use", " on"):
        assert banned not in lowered, banned
    assert LOGO_SVG.count("#F5C518") == 1 and "#0E1116" not in LOGO_SVG
    assert "'unsafe-inline'" not in PAGE_CSP


def test_waiting_page_reloads_itself_without_script():
    from muster.page import render_wait

    page = render_wait("looking for <b>Codex</b>", 7, 33, 2.4)
    assert '<meta http-equiv="refresh" content="1">' in page
    assert '<progress value="7" max="33">' in page and "Step 7 of 33" in page
    assert "&lt;b&gt;Codex" in page and "<b>" not in page
    assert "<script" not in page.lower() and f"<style>{CSS}</style>" in page
    assert '<progress value="1" max="1">' in render_wait("", 5, 0, 0)


def test_a_slow_reading_shows_progress_then_the_roll(report):
    release = threading.Event()
    calls = []

    def slow(progress):
        calls.append(1)
        progress("blackbox is reading Codex session 2 of 5", 31, 33)
        assert release.wait(5)
        return report

    srv = Server(slow)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cookie = f"muster={srv.token}"
        for _ in range(2):   # a reload while reading does not start a second reading
            response, body = ask(srv, "/", cookie=cookie)
            assert response.status == 200 and "Calling the roll" in body
            assert "Blackbox is reading Codex session 2 of 5. Step 31 of 33" in body
            assert response.getheader("Content-Security-Policy") == CSP
        release.set()
        response, body = ask(srv, "/report.json", cookie=cookie)
        assert response.status == 200 and '"tool_version"' in body
        response, body = ask(srv, "/", cookie=cookie)
        assert "The roll" in body and "Calling the roll" not in body
        assert calls == [1]
    finally:
        release.set()
        srv.shutdown()
        srv.server_close()


def test_a_finished_reading_is_shown_even_when_the_reload_comes_late(report, monkeypatch):
    import muster.server as server_module

    monkeypatch.setattr(server_module, "_CACHE_SECONDS", 0.0)
    srv = Server(lambda progress: report)
    try:
        srv.start_reading().join()
        assert srv.report(wait=0) is report      # unseen, so shown although it is "old"
    finally:
        srv.server_close()


def test_a_failed_reading_names_the_error_type_only():
    def broken(progress):
        raise RuntimeError("/home/someone/.secret-path")

    srv = Server(broken)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        response, body = ask(srv, "/", cookie=f"muster={srv.token}")
        assert response.status == 500 and "RuntimeError" in body and "secret-path" not in body
    finally:
        srv.shutdown()
        srv.server_close()
