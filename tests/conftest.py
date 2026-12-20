import json, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pytest

from aegis.db import Store
from aegis.scope import Authorisation, Scope, ScopeGuard

INDEX = b"""<html><head><meta name="generator" content="WordPress 5.1.1">
<script src="/static/jquery-1.12.4.min.js"></script>
<script src="https://cdn.example.net/lib.js"></script>
<script src="/static/app.js"></script></head>
<body><!-- TODO remove password before launch --><img src="http://insecure.example.net/x.png">
<form method="post" action="/login"><input type="password" name="p"></form></body></html>"""
APPJS = b'var cfg={key:"AKIAABCDEFGHIJKLMNOP"};\n//# sourceMappingURL=app.js.map\n'


class Weak(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body=b"", ct="text/html", extra=()):
        self.send_response(code); self.send_header("Content-Type", ct)
        for k, v in extra: self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/": return self._send(200, INDEX, extra=[("Server", "Apache/2.4.29 (Ubuntu)"), ("X-Powered-By", "PHP/7.2.1"),
                      ("Set-Cookie", "PHPSESSID=abc123; Path=/"), ("Access-Control-Allow-Origin", self.headers.get("Origin", "")),
                      ("Access-Control-Allow-Credentials", "true")])
        if p == "/.env": return self._send(200, b"DB_PASSWORD=hunter2hunter2\nAPP_KEY=base64:abc\n", "text/plain")
        if p == "/.git/config": return self._send(200, b"[core]\n\trepositoryformatversion = 0\n", "text/plain")
        if p == "/phpinfo.php": return self._send(200, b"<title>phpinfo()</title>PHP Version 7.2.1")
        if p == "/uploads/": return self._send(200, b"<html><title>Index of /uploads/</title></html>")
        if p == "/static/app.js": return self._send(200, APPJS, "application/javascript")
        if p == "/static/app.js.map": return self._send(200, b'{"version":3,"sources":["src/a.js"]}', "application/json")
        if p == "/static/jquery-1.12.4.min.js": return self._send(200, b"/*jq*/", "application/javascript")
        return self._send(404, b"nope")
    def do_OPTIONS(self): self._send(200, b"", extra=[("Allow", "GET,POST,PUT,DELETE,TRACE")])


class Hardened(Weak):
    def do_GET(self):
        p = self.path.split("?")[0]
        hdr = [("Strict-Transport-Security", "max-age=31536000"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
               ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Permissions-Policy", "camera=()"),
               ("Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Lax")]
        if p == "/": return self._send(200, b"<html><body>hello</body></html>", extra=hdr)
        return self._send(404, b"nope", extra=hdr)
    def do_OPTIONS(self): self._send(200, b"", extra=[("Allow", "GET,HEAD")])


class Soft404(Weak):
    """Returns 200 + same page for any path (SPA catch-all) - must not create exposed-file false positives."""
    def do_GET(self): self._send(200, b"<html><body>app shell " + b"x" * 300 + b"</body></html>")
    def do_OPTIONS(self): self._send(200)


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture(scope="module")
def weak_url():
    s = serve(Weak); yield f"http://127.0.0.1:{s.server_port}"; s.shutdown()

@pytest.fixture(scope="module")
def hard_url():
    s = serve(Hardened); yield f"http://127.0.0.1:{s.server_port}"; s.shutdown()

@pytest.fixture(scope="module")
def soft_url():
    s = serve(Soft404); yield f"http://127.0.0.1:{s.server_port}"; s.shutdown()


def make_guard(host="127.0.0.1", profile="active_safe", **kw):
    sc = Scope(include_hosts=[host], allow_private_ips=True, max_rps=500, **kw)
    au = Authorisation("Test Client Ltd", "Lab test authorisation ref TEST-001", time.time() + 3600, profile)
    return ScopeGuard(sc, au)

@pytest.fixture
def store(tmp_path):
    import os
    pg = os.environ.get("AEGIS_PG_TEST")
    if pg:                                    # CI runs the pipeline tests against real PostgreSQL too
        from aegis.db import Base
        st = Store(pg); Base.metadata.drop_all(st.engine); Base.metadata.create_all(st.engine)
        return st
    return Store(f"sqlite:///{tmp_path/'t.db'}")
