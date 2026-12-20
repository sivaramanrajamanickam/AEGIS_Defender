"""Crawler + authenticated assessment against a deliberately flawed local app."""
import asyncio, json, re, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import pytest

from aegis.modules import crawler
from aegis.modules.auth import Account, AuthConfig, scrub
from aegis.modules.web import WebAuditor
from aegis.scope import Authorisation, Scope, ScopeGuard

USERS = {"alice": ("alicepass-9X", "user", 1), "bob": ("bobpass-7Q", "admin", 2)}


class App(BaseHTTPRequestHandler):
    sessions: dict = {}
    hits: list = []
    def log_message(self, *a): pass

    def _user(self):
        ck = dict(x.strip().split("=", 1) for x in self.headers.get("Cookie", "").split(";") if "=" in x)
        return self.sessions.get(ck.get("SID", ""))

    def _send(self, code, body="", extra=(), ct="text/html"):
        self.send_response(code); self.send_header("Content-Type", ct)
        for k, v in extra: self.send_header(k, v)
        self.end_headers(); self.wfile.write(body.encode() if isinstance(body, str) else body)

    def do_GET(self):
        u = urlparse(self.path); p, q = u.path, parse_qs(u.query)
        App.hits.append(self.path)
        me = self._user()
        nav = '<a href="/about">About</a> <a href="/search?q=test">Search</a> <a href="/item?id=1">Item</a> <a href="/go?next=/about">Go</a> <a href="http://elsewhere.invalid/x">ext</a> <a href="/delete?id=1">Delete</a>'
        if p == "/":
            extra = f' <a href="/dashboard">Dashboard</a> <a href="/account?id={me[2]}">Account</a> <a href="/logout">Log out</a>' if me else ' <a href="/login">Login</a>'
            if me and me[1] == "user": extra += ' <a href="/internal-report">Report</a>'
            if me and me[1] == "admin": extra += ' <a href="/admin/users">Admin</a>'
            return self._send(200, f"<html><title>Home</title><body>{nav}{extra}<!-- TODO remove admin password hint --></body></html>")
        if p == "/about": return self._send(200, "<html><title>About</title>about us <a href='/'>home</a></html>")
        if p == "/login":
            return self._send(200, '<html><form method="post" action="/login"><input type="hidden" name="csrf" value="tok123"><input name="username"><input type="password" name="password"></form></html>',
                              extra=[("Set-Cookie", "SID=anon-pre-login; Path=/")])
        if p == "/search": return self._send(200, f"<html>Results for {q.get('q', [''])[0]}</html>")
        if p == "/item":
            v = q.get("id", ["1"])[0]
            return self._send(200, "<html>You have an error in your SQL syntax near '''</html>" if "'" in v else "<html>item</html>")
        if p == "/go": return self._send(302, "", extra=[("Location", q.get("next", ["/"])[0])])
        if p in ("/delete", "/logout"):
            if p == "/logout": return self._send(200, "bye", extra=[("Set-Cookie", "SID=; Max-Age=0; Path=/")])   # does NOT invalidate server-side
            return self._send(200, "deleted")
        if p == "/internal-report": return self._send(200, "<html><title>Internal report</title>Q3 revenue figures and staff salaries " + "x" * 400 + "</html>")   # no auth check!
        if p in ("/dashboard", "/account", "/admin/users"):
            if not me: return self._send(302, "", extra=[("Location", "/login")])
            if p == "/account": return self._send(200, f"<html><title>Account</title>Profile of user {q.get('id', ['?'])[0]} email user{q.get('id', ['?'])[0]}@x.test {'y' * 300}</html>")   # IDOR: no ownership check
            if p == "/admin/users": return self._send(200, "<html><title>All users</title>alice bob carol " + "z" * 300 + "</html>")                                                       # no role check
            return self._send(200, "<html><title>Dashboard</title>Welcome <a href='/'>home</a></html>")
        return self._send(404, "nope")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); body = parse_qs(self.rfile.read(n).decode())
        App.hits.append("POST " + self.path)
        if self.path == "/login":
            u = body.get("username", [""])[0]; pw = body.get("password", [""])[0]
            if u in USERS and USERS[u][0] == pw:
                App.sessions["anon-pre-login"] = USERS[u]        # fixation: the pre-login id is promoted, never replaced
                return self._send(302, "", extra=[("Location", "/"), ("Set-Cookie", "SID=anon-pre-login; Path=/")])
            return self._send(200, "<html>Invalid username or password. try again <form method=post><input name=username><input type=password name=password></form></html>")
        return self._send(404, "nope")


@pytest.fixture
def app():
    App.sessions, App.hits = {}, []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def guard(profile="advanced"):
    sc = Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=500)
    return ScopeGuard(sc, Authorisation("Test Client", "Lab authorisation TEST-002 for crawler tests", time.time() + 3600, profile, advanced_approved=True))


def run(url, **kw):
    prof = kw.pop("profile", "advanced")
    return asyncio.run(WebAuditor(guard(prof), url, prof, **kw).run())


def titles(wa): return [f.title for f in wa.findings]


def test_anonymous_crawl_finds_pages_skips_dangerous_links(app):
    wa = run(app, profile="active_safe")
    cr = next(a for a in wa.assets if a["type"] == "crawl_summary")
    pages = {a["value"] for a in wa.assets if a["type"] == "page"}
    assert any(p.endswith("/about") for p in pages) and any("/item?id=1" in p for p in pages)
    assert not any(h.startswith("/delete") or h.startswith("/logout") for h in App.hits), "crawler requested a state-changing-looking link"
    assert cr["skipped"].get("state-changing-looking links", 0) >= 1
    assert "elsewhere.invalid" not in " ".join(App.hits)
    c = next(c for c in wa.checks if c.id == "crawl")
    assert c.status == "executed" and "pages fetched" in c.detail
    assert any("Sensitive-looking HTML comment" in t for t in titles(wa))
    a = next(c for c in wa.checks if c.id == "authenticated")
    assert a.status == "skipped" and "no test account" in a.detail


def test_crawl_limit_is_reported_not_silent(app):
    wa = run(app, profile="active_safe", crawl={"max_pages": 2})
    cr = next(a for a in wa.assets if a["type"] == "crawl_summary")
    assert cr["pages"] == 2 and "page limit" in cr["limit"]
    assert "STOPPED" in next(c for c in wa.checks if c.id == "crawl").detail


def test_crawl_disabled_says_so(app):
    wa = run(app, profile="active_safe", crawl={"enabled": False})
    assert "disabled by the operator" in next(c for c in wa.checks if c.id == "crawl").detail


def test_param_probes_need_advanced_and_find_issues(app):
    assert "param-probes" not in {c.id for c in run(app, profile="active_safe").checks if c.status == "executed"}
    wa = run(app)
    t = titles(wa)
    assert any("reflected without encoding" in x for x in t)
    assert any("database error" in x for x in t)
    assert any("Open redirect" in x for x in t)


def test_authenticated_scan_two_accounts(app):
    cfg = AuthConfig([Account("user", "alice", "alicepass-9X"), Account("admin", "bob", "bobpass-7Q")])
    wa = run(app, auth_cfg=cfg)
    t = titles(wa)
    sess = {a["value"]: a for a in wa.assets if a["type"] == "auth_session"}
    assert sess["user"]["ok"] and sess["admin"]["ok"], sess
    # both accounts were crawled behind the login
    assert {a["as"] for a in wa.assets if a["type"] == "page"} >= {"anonymous", "logged in as user", "logged in as admin"}
    assert any("not renewed at login" in x for x in t)                              # session fixation
    assert any("Session cookie 'SID'" in x for x in t) or any("Session identifier" in x for x in t)
    anon = [f.url for f in wa.findings if "reachable without logging in" in f.title]
    assert [u.rsplit("/", 1)[1] for u in anon] == ["internal-report"], anon         # only the page with no auth check, no false hits
    assert any("can open a page that only" in x and "possible IDOR" in x for x in t)
    assert any("function-level" in x for x in t)                                     # alice reaching /admin/users
    assert any("stays valid after logout" in x for x in t)
    # signed-in crawl did not press destructive links
    assert not any(h.startswith("/delete") for h in App.hits)
    # credentials appear nowhere
    blob = json.dumps([f.to_dict() for f in wa.findings] + [c.__dict__ for c in wa.checks] + wa.assets)
    assert "alicepass-9X" not in blob and "bobpass-7Q" not in blob


def test_wrong_password_one_attempt_and_clear_message(app):
    cfg = AuthConfig([Account("user", "alice", "WRONG-pass-123")])
    wa = run(app, auth_cfg=cfg, profile="active_safe")
    posts = [h for h in App.hits if h == "POST /login"]
    assert len(posts) == 1, "AEGIS must make exactly one login attempt"
    f = next(f for f in wa.findings if "NOT performed" in f.title)
    assert f.severity == "info" and "NOT" in next(c for c in wa.checks if c.id == "authenticated").detail.upper()
    assert not any(a for a in wa.assets if a["type"] == "auth_session" and a["ok"])


def test_single_account_states_comparison_not_done(app):
    wa = run(app, auth_cfg=AuthConfig([Account("user", "alice", "alicepass-9X")]), profile="active_safe")
    assert "NOT performed" in next(c for c in wa.checks if c.id == "authenticated").detail


def test_cookie_supplied_session(app):
    App.sessions["tok-from-client"] = USERS["alice"]
    wa = run(app, auth_cfg=AuthConfig([Account("user", cookie="SID=tok-from-client")]), profile="active_safe")
    assert any(a["type"] == "auth_session" and a["ok"] for a in wa.assets)
    assert "tok-from-client" not in json.dumps([f.to_dict() for f in wa.findings])


def test_scope_still_enforced_on_crawl(app):
    g = guard("active_safe"); g.scope.exclude_paths = ["/about"]
    wa = asyncio.run(WebAuditor(g, app, "active_safe").run())
    assert not any(h == "/about" for h in App.hits)


def test_scrub_and_public():
    cfg = AuthConfig([Account("a", "u", "pw-secret-1"), Account("b", cookie="SID=abc123456")])
    assert scrub("x pw-secret-1 y SID=abc123456", cfg.secrets()) == "x [REDACTED] y [REDACTED]"
    assert cfg.public() == {"accounts": ["a", "b"], "mode": "form"}         # labels only: no usernames, no secrets
    assert "pw-secret" not in repr(cfg.accounts[0])


def test_api_requires_confirmation_for_accounts(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from aegis import api
    from aegis.db import Store
    monkeypatch.setattr(api, "store", Store(f"sqlite:///{tmp_path/'a.db'}")); monkeypatch.setattr(api, "TOKEN", "t")
    c = TestClient(api.app)
    body = {"url": "http://127.0.0.1:9", "authorised_by": "x", "statement": "written permission ref 1234", "include": ["127.0.0.1"],
            "accounts": [{"label": "user", "username": "a", "password": "supersecret1"}]}
    r = c.post("/api/scans", json=body, headers={"Authorization": "Bearer t"})
    assert r.status_code == 400 and "supersecret1" not in r.text
