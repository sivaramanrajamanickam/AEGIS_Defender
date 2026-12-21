import asyncio, json
from http.server import BaseHTTPRequestHandler
from aegis.modules.web import WebAuditor
from aegis.modules import cloud
from tests.conftest import make_guard, serve


class ApiSite(BaseHTTPRequestHandler):
    hits = []
    def log_message(self, *a): pass
    def _s(self, code, body=b"", ct="text/html", extra=()):
        self.send_response(code); self.send_header("Content-Type", ct)
        for k, v in extra: self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/":
            return self._s(200, b'<html><img src="https://assets-bucket.s3.amazonaws.com/a.png"><script src="/a.js"></script><form method="post" action="/login"><input name="email"><input type="password" name="pw"></form></form>'
                              b'<div style="display:none">cheap viagra pills</div><iframe src="http://evil.example/x" width="0" height="0"></iframe></html>')
        if p == "/a.js": return self._s(200, b"var s=document.createElement('script');s.src='https://coinhive.com/lib/coinhive.min.js';", "application/javascript")
        if p == "/api/users": return self._s(200, json.dumps([{"id": 1, "email": "a@x.com", "password_hash": "abcdef123456"}]).encode(), "application/json")
        if p == "/api/config": return self._s(200, json.dumps({"mode": "prod"}).encode(), "application/json")
        if p == "/api/admin": return self._s(403, b"no")
        if p == "/_cat/indices": return self._s(200, b"green open logs 1 1 10 0 1kb 1kb")
        if p == "/metrics": return self._s(200, b"# HELP up x\nup 1")
        if p == "/wp-json/wp/v2/users": return self._s(200, b'[{"id":1,"slug":"admin"}]', "application/json")
        if p.startswith("/api/aegis-"): return self._s(500, b"Traceback (most recent call last):\n  File x")
        return self._s(404, b"nope")
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._s(200, b"<html>Invalid login</html>")


def run(url, profile):
    import time
    from aegis.scope import Authorisation, Scope, ScopeGuard
    g = ScopeGuard(Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=500),
                   Authorisation("Test Client Ltd", "Lab test authorisation ref TEST-001", time.time() + 3600, profile, advanced_approved=True))
    return asyncio.run(WebAuditor(g, url, profile).run())


def test_api_malware_cloud_findings():
    s = serve(ApiSite)
    try:
        wa = run(f"http://127.0.0.1:{s.server_port}", "active_safe")
    finally:
        s.shutdown()
    r = {f.rule_id for f in wa.findings}
    for x in ["api:es-open", "api:metrics", "api:wp-users", "api:verbose-error", "api:sensitive:/api/users", "api:unauth:/api/config",
              "malware:miner", "malware:hidden-iframe", "malware:seo-spam"]:
        assert x in r, f"missing {x}; {sorted(r)}"
    assert "api:unauth:/api/admin" not in r                      # 403 = protected, not exposed
    assert any(a.get("type") == "api_endpoint" and a.get("protected") for a in wa.assets)
    sens = next(f for f in wa.findings if f.rule_id == "api:sensitive:/api/users")
    assert "abcdef123456" not in sens.evidence and "a@x.com" not in sens.evidence       # values never stored
    # rate-limit modules are skipped below profile advanced, and say so
    assert next(c for c in wa.checks if c.id == "ratelimit-burst").status == "skipped"


def test_ratelimit_advanced():
    s = serve(ApiSite)
    try:
        wa = run(f"http://127.0.0.1:{s.server_port}", "advanced")
    finally:
        s.shutdown()
    r = {f.rule_id for f in wa.findings}
    assert "ratelimit:none-burst" in r and "ratelimit:login" in r, sorted(r)
    assert all(c.status != "error" for c in wa.checks if c.id.startswith("ratelimit")), [c for c in wa.checks if c.status == "error"]


def test_ratelimit_detects_limiter():
    class Limited(ApiSite):
        n = 0
        def do_GET(self):
            Limited.n += 1
            if Limited.n > 10 and self.path == "/": return self._s(429, b"slow down", extra=[("Retry-After", "5")])
            return super().do_GET()
    s = serve(Limited)
    try:
        wa = run(f"http://127.0.0.1:{s.server_port}", "advanced")
    finally:
        s.shutdown()
    assert "ratelimit:none-burst" not in {f.rule_id for f in wa.findings}


def test_bucket_parsing_and_classification():
    refs = cloud.find_bucket_refs('<img src="https://my-bkt.s3.eu-west-1.amazonaws.com/x"> https://storage.googleapis.com/gbk/a https://acct.blob.core.windows.net/cont/f')
    assert ("s3", "my-bkt", "") in refs and ("gcs", "gbk", "") in refs and ("azure", "acct", "cont") in refs
    assert cloud.classify_listing("s3", 200, "<ListBucketResult xmlns=...>") == "listable"
    assert cloud.classify_listing("s3", 403, "<Error><Code>AccessDenied</Code>") == "exists-private"
    assert cloud.classify_listing("s3", 404, "NoSuchBucket") is None


def test_dangling_dns(monkeypatch):
    monkeypatch.setattr(cloud, "_resolve_cname", lambda h: ["gone-app.herokuapp.com."] if h == "old.example.test" else [])
    monkeypatch.setattr(cloud, "_resolves", lambda n: False)
    class A:  # minimal auditor
        host = "example.test"; assets = [{"type": "subdomain", "value": "old.example.test"}]; findings = []
        def add(self, **kw):
            from aegis.models import Finding; self.findings.append(Finding(source="aegis-web", **kw))
    a = A(); asyncio.run(cloud.check_dangling_dns(a))
    assert [f.rule_id for f in a.findings] == ["cloud:dangling-dns:old.example.test"]


def test_guessed_bucket_names_are_opt_in():
    g = make_guard()
    assert g.scope.probe_cloud_names is False


def test_discover_paths_finds_backup_and_redirect_handler():
    import asyncio
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from aegis.modules.web import WebAuditor

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/":
                code, body = 200, b'<a href="/p.php">x</a>'
            elif self.path == "/p.php":
                code, body = 200, b"page"
            elif self.path == "/p.php.backup":
                code, body = 200, b"<?php $password='x'; ?>"
            elif self.path.startswith("/redirect.php"):
                code, body = (302, b"") if "url=" in self.path else (400, b"missing")
            else:
                code, body = 404, b"nope"
            self.send_response(code)
            if code == 302:
                self.send_header("Location", self.path.split("url=")[1])
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        from tests.test_crawl_auth import guard
        wa = asyncio.run(WebAuditor(guard("advanced"), base, "advanced", crawl={"enabled": True, "max_pages": 5, "max_depth": 1, "max_seconds": 30}).run())
        ids = [f.rule_id for f in wa.findings]
        assert "exposed:/p.php.backup" in ids, (list(wa.crawl_res.pages), [(c.id, c.status, str(c.detail)[:200]) for c in wa.checks if c.id=="param-probes"])
    finally:
        srv.shutdown()
