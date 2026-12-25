"""Library flaws are asked for at the addresses of the site itself: a weak and a repaired copy of each are answered by a tiny local server."""
import asyncio
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

import httpx
import pytest

from aegis.modules import knownflaws, tokens
from aegis.modules.auth import AuthConfig
from aegis.modules.web import WebAuditor
from aegis.scope import Authorisation, Scope, ScopeGuard

FORM = '<html><a href="/robots">r</a><a href="/x.cgi">c</a><form method="post" action="/users"><input name="username"></form></html>'


def server(weak: bool):
    class H(BaseHTTPRequestHandler):
        def _out(self, text, code=200):
            b = text.encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            ua = self.headers.get("User-Agent", "")
            if weak and self.path == "/robots" and "etc/passwd{{" in self.headers.get("Accept", ""):
                return self._out("root:x:0:0:root:/root:/bin/sh\n")
            m = re.search(r"aeg\$\(\((\d+)\*(\d+)\)\)", ua)
            if weak and self.path == "/x.cgi" and m:
                return self._out(f"aeg{int(m[1]) * int(m[2])}")
            m = re.search(r"jndi:ldap://127\.0\.0\.1:(\d+)/(\w+)", self.headers.get("X-Api-Version", ""))
            if weak and m:                                     # what a logger does: say hello, wait for the welcome, ask for the name
                with socket.create_connection(("127.0.0.1", int(m[1])), 3) as s:
                    s.sendall(b"0\x0c\x02\x01\x01`\x07\x02\x01\x03\x04\x00\x80\x00")
                    s.recv(100)
                    s.sendall(b"0\x20\x02\x01\x02c" + m[2].encode())
            self._out(FORM if self.path == "/" else "ok " + self.path)

        def do_POST(self):
            body = unquote_plus(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
            m = re.search(r"invoke\(null,(\d+)L\)", body)
            if weak and m:
                time.sleep(int(m[1]) / 1000)
            self._out("error", 500)

        def log_message(self, *a):
            pass
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


async def scan(base, disposable=True):
    g = ScopeGuard(Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=100), Authorisation("test", "throw-away test server", time.time() + 600, "advanced", advanced_approved=True))
    from aegis.modules import crawler
    wa = WebAuditor(g, base, "advanced", auth_cfg=AuthConfig([], write_approved=True, manifest={"disposable": disposable}))
    async with httpx.AsyncClient() as c:
        wa.client = c
        wa.home = await c.get(base)
        wa.crawl_res = await crawler.crawl(wa, c, [base + "/"])
        return await knownflaws.run(wa)


@pytest.mark.parametrize("weak", [True, False])
def test_library_flaws(weak):
    s = server(weak)
    try:
        fs, note = asyncio.run(scan(f"http://127.0.0.1:{s.server_address[1]}"))
    finally:
        s.shutdown()
    assert "FAILED" not in note
    assert {c for f in fs for c in f.cve} == ({"CVE-2019-5418", "CVE-2014-6271", "CVE-2021-44228", "CVE-2018-1273"} if weak else set())


def test_pause_test_needs_a_disposable_target():
    s = server(True)
    try:
        fs, note = asyncio.run(scan(f"http://127.0.0.1:{s.server_address[1]}", disposable=False))
    finally:
        s.shutdown()
    assert "NOT tested" in note and not any("CVE-2018-1273" in f.cve for f in fs)


def test_session_cookie_with_a_shipped_key():
    # a cookie as Superset 2.0.1 hands it to a visitor, signed here with its shipped key and with a private one
    import hashlib
    import hmac

    def cookie(key):
        body = "eyJsb2NhbGUiOiJlbiJ9.ay5IrA"
        k = hmac.new(key, b"cookie-session", hashlib.sha1).digest()
        return body + "." + tokens.b64(hmac.new(k, body.encode(), hashlib.sha1).digest())
    assert tokens.shipped_key(cookie(b"CHANGE_ME_TO_A_COMPLEX_RANDOM_SECRET")).startswith("CHANGE_ME")
    assert tokens.shipped_key(cookie(b"k3yTh4tNobodyKnows-9f81")) == "" and tokens.shipped_key("just-a-value") == ""


def test_product_name_reading_never_freezes():
    wa = WebAuditor.__new__(WebAuditor)
    wa.home, wa.home_text = httpx.Response(200), "<img src='data:image/png;base64," + "iVBOR" * 60_000 + "'> Confluence <meta name='generator' content='x'>"
    t0 = time.monotonic()
    wa._tech()
    assert time.monotonic() - t0 < 2
