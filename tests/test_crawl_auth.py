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


# ------------------------------------------------------------------ brake, browser pass, ZAP hand-off ---
class Busy(BaseHTTPRequestHandler):
    hits = []
    def log_message(self, *a): pass
    def do_GET(self):
        Busy.hits.append(self.path)
        if self.path == "/":
            body = b"<html>" + b"".join(b'<a href="/p%d">p</a>' % i for i in range(30)) + b"</html>"
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body); return
        self.send_response(429); self.send_header("Retry-After", "0"); self.end_headers()


def test_crawl_stops_when_server_says_slow_down():
    Busy.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Busy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    g = guard("active_safe")
    wa = asyncio.run(WebAuditor(g, f"http://127.0.0.1:{srv.server_port}", "active_safe").run())
    srv.shutdown()
    d = next(c for c in wa.checks if c.id == "crawl").detail
    assert "STOPPED" in d and "slow down" in d
    assert g.scope.max_rps < 500                                    # request rate was reduced
    assert len([h for h in Busy.hits if h.startswith("/p")]) <= 12   # and it did not keep hammering


class Spa(BaseHTTPRequestHandler):
    hits = []
    def log_message(self, *a): pass
    def _s(self, body, ct="text/html"):
        self.send_response(200); self.send_header("Content-Type", ct); self.end_headers(); self.wfile.write(body.encode())
    def do_GET(self):
        Spa.hits.append("GET " + self.path)
        if self.path == "/":
            return self._s("<html><title>spa</title><div id=app></div><script>"
                           "document.getElementById('app').innerHTML='<a href=\"/hidden-page\">hidden</a> <a href=\"/logout\">out</a>';"
                           "fetch('/api/data').then(r=>r.text());"
                           "fetch('/api/write',{method:'POST',body:'x'});"
                           "fetch('http://elsewhere.invalid/track');"
                           "</script></html>")
        if self.path == "/hidden-page": return self._s("<html><title>Hidden</title>only reachable through JavaScript</html>")
        if self.path == "/api/data": return self._s('{"ok":1}', "application/json")
        self.send_response(404); self.end_headers()
    def do_POST(self):
        Spa.hits.append("POST " + self.path); self.send_response(200); self.end_headers()


def _have_browser():
    from aegis.modules import jscrawl
    if not jscrawl.available()[0]: return False
    try:
        async def t():
            from playwright.async_api import async_playwright
            async with async_playwright() as pw:
                b = await jscrawl._launch(pw); await b.close()
        asyncio.run(t()); return True
    except Exception:
        return False


@pytest.mark.skipif(not _have_browser(), reason="no headless browser available")
def test_browser_pass_finds_js_pages_and_blocks_writes():
    Spa.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Spa)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    plain = run(base, profile="active_safe")
    assert not any(a["value"].endswith("/hidden-page") for a in plain.assets if a["type"] == "page")   # plain HTML crawl cannot see it
    Spa.hits = []
    wa = run(base, profile="active_safe", crawl={"js": True})
    srv.shutdown()
    pages = {a["value"]: a for a in wa.assets if a["type"] == "page"}
    assert any(u.endswith("/hidden-page") for u in pages), "browser pass did not find the JavaScript-built link"
    assert any(a["type"] == "endpoint" and a["value"].endswith("/api/data") for a in wa.assets)
    assert "POST /api/write" not in Spa.hits, "browser was allowed to send a write request"
    assert "GET /logout" not in Spa.hits and not any("elsewhere" in h for h in Spa.hits)
    d = next(c for c in wa.checks if c.id == "crawl").detail
    assert "browser pass" in d and "blocked 1 write" in d, d


def test_browser_pass_missing_is_reported(monkeypatch, app):
    from aegis.modules import jscrawl
    monkeypatch.setattr(jscrawl, "async_playwright", None)
    wa = run(app, profile="active_safe", crawl={"js": True})
    assert "JavaScript crawl NOT performed" in next(c for c in wa.checks if c.id == "crawl").detail


def test_fresh_headers_and_zap_command(app):
    from aegis.adapters.tools import ZAP
    cfg = AuthConfig([Account("user", "alice", "alicepass-9X")])
    g = guard("active_safe")
    wa = WebAuditor(g, app, "active_safe", auth_cfg=cfg)
    asyncio.run(wa.run())
    hdr, who = asyncio.run(wa.fresh_headers())
    assert who == "user" and "SID=" in hdr["Cookie"]
    z = ZAP(); z.auth_headers = hdr
    cmd = z.command("http://x", "/zap/wrk/zap-report.json", 5, "active_safe")
    assert cmd[0] == "zap-baseline.py" and "-z" in cmd and "replacer.full_list(0).replacement=SID=" in cmd[-1]
    assert "globalexcludeurl" in cmd[-1] and "log-?out" in cmd[-1]
    z.active = True
    assert z.command("http://x", "r.json", 5, "advanced")[0] == "zap-full-scan.py"
    assert "alicepass-9X" not in cmd[-1]


def test_zap_active_refused_without_approval(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from aegis import api
    from aegis.db import Store
    monkeypatch.setattr(api, "store", Store(f"sqlite:///{tmp_path/'z.db'}")); monkeypatch.setattr(api, "TOKEN", "t")
    r = TestClient(api.app).post("/api/scans", json={"url": "http://127.0.0.1:9", "authorised_by": "x", "statement": "written permission ref 1234", "profile": "active_safe", "zap_active": True},
                                 headers={"Authorization": "Bearer t"})
    d = r.json()["detail"]; assert r.status_code == 400 and 'set "How deep?" to Advanced' in d and "approve" in d


def test_pipeline_hands_session_to_zap_and_scrubs(app, store, monkeypatch):
    from aegis.adapters import ADAPTERS
    from aegis.adapters.base import AdapterResult
    from aegis.models import Finding
    from aegis.pipeline import register_target, run_scan
    seen = {}
    async def fake_run(self, target, rps=5.0, profile="passive", workdir=None):
        seen["headers"], seen["cmd"] = dict(self.auth_headers), self.command(target, "/zap/wrk/z.json", rps, profile)
        ck = self.auth_headers["Cookie"]
        return AdapterResult(tool="zap", status="ok", raw=f"spider used {ck}", findings=[Finding(title="x", category="c", severity="low", asset="a", source="zap", evidence=f"sent {ck}")])
    monkeypatch.setattr(ADAPTERS["zap"], "run", fake_run)
    sc = Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=500)
    a = Authorisation("Test Client", "Lab authorisation TEST-003 for zap hand-off test", time.time() + 3600, "active_safe")
    tid = register_target(store, app, sc, a)
    cfg = AuthConfig([Account("user", "alice", "alicepass-9X")])
    sid = asyncio.run(run_scan(store, tid, tools=["zap"], enrich=False, auth_cfg=cfg))
    assert "SID=" in seen["headers"]["Cookie"] and seen["cmd"][0] == "zap-baseline.py"
    ex = {t.tool: t for t in store.tool_execs(sid)}["zap"]
    ck = seen["headers"]["Cookie"]
    assert ck not in (ex.raw_output or "") and ck not in (ex.findings_json or "") and "signed in as 'user'" in ex.detail
    assert "alicepass-9X" not in json.dumps(store.get_scan(sid).params_json)


# ---------------------------------------------------------------- browser login (JavaScript-drawn login form) ---
class JsLogin(BaseHTTPRequestHandler):
    """A Next.js-style app: the login form does not exist in the HTML, JavaScript draws it. Login = JSON POST."""
    logins: list = []
    writes: list = []
    def log_message(self, *a): pass
    def _s(self, body, ct="text/html", code=200, extra=()):
        self.send_response(code); self.send_header("Content-Type", ct)
        for k, v in extra: self.send_header(k, v)
        self.end_headers(); self.wfile.write(body.encode())
    def do_GET(self):
        ck = self.headers.get("Cookie", "")
        if self.path.startswith(("/auth/login", "/")) and not self.path.startswith(("/api", "/dash", "/logout")):
            return self._s("<html><title>SEMS</title><div id=app></div><script>"
                           "fetch('/api/track',{method:'POST',body:'x'});"          # stray write BEFORE login: must be blocked
                           "const a=document.getElementById('app');const W='<p>Welcome</p><button>Log out</button> <a href=/dash>Dashboard</a>';"
                           "if(localStorage.getItem('auth_token')){a.innerHTML=W}else{"
                           "a.innerHTML='<h1>Sign in</h1><input id=u placeholder=\"Username\"><input id=p type=password placeholder=\"Password\"><button id=go>Login</button><div id=msg role=alert></div>';"
                           "document.getElementById('go').onclick=async()=>{const r=await fetch('/api/login',{method:'POST',headers:{'content-type':'application/json'},"
                           "body:JSON.stringify({username:u.value,password:p.value})});"
                           "if(r.ok){const j=await r.json();localStorage.setItem('auth_token',j.token);a.innerHTML=W;}"
                           "else{document.getElementById('msg').innerText='Invalid credentials, try again';}};}"
                           "</script></html>")
        if self.path == "/dash": return self._s("<html><title>Dash</title>secret dashboard " + "d" * 300 + "</html>") if "JSID=" in ck else self._s("denied", code=401)
        if self.path == "/api/me": return self._s('{"me":"alice"}', "application/json") if "JSID=" in ck else self._s("{}", "application/json", 401)
        self._s("nope", code=404)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); body = self.rfile.read(n).decode()
        if self.path == "/api/login":
            JsLogin.logins.append(body)
            j = json.loads(body)
            if j.get("username") == "alice" and j.get("password") == "jspass-4Z!k":
                tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXZhbHVl"
                return self._s(json.dumps({"token": tok}), "application/json", extra=[("Set-Cookie", "JSID=js-session-abc123; Path=/")])
            return self._s('{"error":"bad"}', "application/json", 401)
        JsLogin.writes.append(self.path); self._s("{}", "application/json")


@pytest.fixture
def jsapp():
    JsLogin.logins, JsLogin.writes = [], []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), JsLogin)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.mark.skipif(not _have_browser(), reason="no headless browser available")
@pytest.mark.parametrize("mode", ["form", "browser"])
def test_browser_login_on_javascript_form(jsapp, mode):
    """mode=form must fall back to the browser by itself when the page source has no form (the chsmelaka.com case)."""
    cfg = AuthConfig([Account("user", "alice", "jspass-4Z!k")], jsapp + "/auth/login", mode)
    wa = run(jsapp, profile="active_safe", auth_cfg=cfg, crawl={"enabled": True, "max_pages": 20, "max_depth": 2, "max_seconds": 60, "js": True})
    sess = next(a for a in wa.assets if a["type"] == "auth_session")
    assert sess["ok"], sess["detail"]
    assert "real browser" in sess["detail"]
    assert len(JsLogin.logins) >= 1 and all("jspass" in x for x in JsLogin.logins)
    assert "/api/track" not in JsLogin.writes                        # the page's stray POST before login was blocked in the browser
    assert any(p["value"].endswith("/dash") for p in wa.assets if p["type"] == "page" and p.get("as") == "logged in as user")   # signed-in crawl reached it
    blob = json.dumps([f.__dict__ for f in wa.findings], default=str) + json.dumps(wa.assets, default=str) + json.dumps([c.__dict__ for c in wa.checks], default=str)
    for secret in ("jspass-4Z!k", "js-session-abc123", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9"):
        assert secret not in blob
    assert any("missing" in t and "JSID" in t for t in titles(wa))   # cookie flags are judged from the browser's cookie too


@pytest.mark.skipif(not _have_browser(), reason="no headless browser available")
def test_browser_login_wrong_password_is_one_attempt(jsapp):
    cfg = AuthConfig([Account("user", "alice", "WRONG-pass-99")], jsapp + "/auth/login", "browser")
    wa = run(jsapp, profile="active_safe", auth_cfg=cfg, crawl={"enabled": True, "max_pages": 10, "max_depth": 1, "max_seconds": 30, "js": False})
    sess = next(a for a in wa.assets if a["type"] == "auth_session")
    assert not sess["ok"] and ("login-failure" in sess["detail"] or "not accepted" in sess["detail"])
    assert len(JsLogin.logins) == 1                                  # one attempt, no retries
    assert any("NOT performed" in t for t in titles(wa))
    assert "WRONG-pass-99" not in json.dumps([f.__dict__ for f in wa.findings], default=str) + json.dumps(wa.assets, default=str)


@pytest.mark.skipif(not _have_browser(), reason="no headless browser available")
def test_browser_login_with_named_boxes_and_bad_names(jsapp):
    crawl = {"enabled": False}
    good = AuthConfig([Account("user", "alice", "jspass-4Z!k")], jsapp + "/auth/login", "browser", user_selector="#u", pass_selector="#p")
    wa = run(jsapp, profile="active_safe", auth_cfg=good, crawl=crawl)
    s = next(a for a in wa.assets if a["type"] == "auth_session")
    assert s["ok"], s["detail"]
    JsLogin.logins.clear()
    bad = AuthConfig([Account("user", "alice", "jspass-4Z!k")], jsapp + "/auth/login", "browser", user_selector="#nope", pass_selector="#alsonope")
    wa = run(jsapp, profile="active_safe", auth_cfg=bad, crawl=crawl)
    s = next(a for a in wa.assets if a["type"] == "auth_session")
    assert not s["ok"] and "#nope" in s["detail"] and JsLogin.logins == []        # nothing was typed or sent


def test_api_selector_validation(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from aegis import api
    from aegis.db import Store
    monkeypatch.setattr(api, "store", Store(f"sqlite:///{tmp_path/'s.db'}")); monkeypatch.setattr(api, "TOKEN", "t")
    base = {"url": "http://127.0.0.1:9", "authorised_by": "x", "statement": "written permission ref 1234", "profile": "active_safe", "accounts_authorised": True,
            "accounts": [{"label": "user", "username": "a", "password": "pw123456"}], "login_mode": "browser"}
    c = TestClient(api.app); h = {"Authorization": "Bearer t"}
    assert c.post("/api/scans", json={**base, "user_selector": "#credential"}, headers=h).status_code == 400            # only one of the two
    r = c.post("/api/scans", json={**base, "user_selector": "#a", "pass_selector": "x<script>"}, headers=h)
    assert r.status_code == 400 and "CSS selector" in r.json()["detail"]


@pytest.mark.skipif(not _have_browser(), reason="no headless browser available")
def test_manual_login_person_logs_in_then_presses_button(jsapp, monkeypatch):
    """Simulates the person: AEGIS opens the (here headless) browser, the 'person' types in the page and presses the green button.
    AEGIS must take over the session without ever receiving a password."""
    import asyncio as aio
    from aegis.modules import jscrawl
    monkeypatch.setenv("DISPLAY", ":0")
    real = jscrawl._launch
    seen = []

    async def person(browser):
        for attempt in range(5):                               # the page may still be navigating on a slow machine: retry the whole "person" routine
            try:
                for _ in range(150):                           # wait for AEGIS to open its page
                    await aio.sleep(0.2)
                    ctxs = browser.contexts
                    if ctxs and ctxs[0].pages:
                        try:
                            if await ctxs[0].pages[0].query_selector("#p"):
                                break
                        except Exception:
                            continue
                page = browser.contexts[0].pages[0]
                await page.fill("#u", "alice"); await page.fill("#p", "jspass-4Z!k"); await page.click("#go")
                await page.wait_for_selector("text=Welcome", timeout=15000)
                await page.click("#aegis-done")                # the green button AEGIS injected
                return
            except Exception:
                await aio.sleep(0.5)

    async def fake_launch(pw, headless=True):
        b = await real(pw, headless=True)                      # the test box has no screen, so a headless one stands in
        if not headless:                                       # manual login must ask for a VISIBLE window; only that launch gets the simulated person
            seen.append("visible"); aio.ensure_future(person(b))
        return b
    monkeypatch.setattr(jscrawl, "_launch", fake_launch)
    cfg = AuthConfig([Account("user")], jsapp + "/auth/login", "manual", manual_wait=90)
    wa = run(jsapp, profile="active_safe", auth_cfg=cfg, crawl={"enabled": True, "max_pages": 10, "max_depth": 2, "max_seconds": 40, "js": True})
    sess = next(a for a in wa.assets if a["type"] == "auth_session")
    assert sess["ok"], sess["detail"]
    assert "done by you" in sess["detail"]
    assert seen == ["visible"]
    assert any(p["value"].endswith("/dash") for p in wa.assets if p["type"] == "page" and p.get("as") == "logged in as user")
    blob = json.dumps(wa.assets, default=str) + json.dumps([f.__dict__ for f in wa.findings], default=str)
    assert "js-session-abc123" not in blob and "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9" not in blob


@pytest.mark.skipif(not _have_browser(), reason="playwright not installed")
def test_manual_login_refuses_without_a_screen(jsapp, monkeypatch):
    import sys
    if not sys.platform.startswith("linux"):
        pytest.skip("screen check is Linux-only")
    monkeypatch.delenv("DISPLAY", raising=False); monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    cfg = AuthConfig([Account("user")], jsapp + "/auth/login", "manual")
    wa = run(jsapp, profile="active_safe", auth_cfg=cfg, crawl={"enabled": False})
    sess = next(a for a in wa.assets if a["type"] == "auth_session")
    assert not sess["ok"] and "needs a screen" in sess["detail"]
    assert any("NOT performed" in t for t in titles(wa))


@pytest.mark.skipif(not _have_browser(), reason="no headless browser available")
def test_identity_check_after_login(jsapp):
    base = AuthConfig([Account("user", "alice", "jspass-4Z!k")], jsapp + "/auth/login", "browser", verify_url="/api/me", verify_text="alice")
    wa = run(jsapp, profile="active_safe", auth_cfg=base, crawl={"enabled": False})
    s = next(a for a in wa.assets if a["type"] == "auth_session")
    assert s["ok"] and "Identity check passed" in s["detail"]
    wrong = AuthConfig([Account("user", "alice", "jspass-4Z!k")], jsapp + "/auth/login", "browser", verify_url="/api/me", verify_text="someone-else")
    wa = run(jsapp, profile="active_safe", auth_cfg=wrong, crawl={"enabled": False})
    s = next(a for a in wa.assets if a["type"] == "auth_session")
    assert not s["ok"] and "identity check failed" in s["detail"]
    assert any("NOT performed" in t for t in titles(wa))                 # a failed identity check means no authenticated checks run


def test_scope_refuses_names_that_resolve_to_private_addresses(monkeypatch):
    import socket
    from aegis.scope import ScopeError
    answers = {"evil.test": "10.0.0.5", "meta.test": "169.254.169.254", "v6.test": "::ffff:127.0.0.1", "cgnat.test": "100.64.1.1", "good.test": "93.184.216.34"}
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, *a, **k: [(2, 1, 6, "", (answers[h], 0))])
    auth = Authorisation("T", "Lab authorisation TEST-010 dns", time.time() + 3600, "active_safe")
    g = ScopeGuard(Scope(include_hosts=list(answers)), auth)
    for bad in ("evil.test", "meta.test", "v6.test", "cgnat.test"):
        with pytest.raises(ScopeError, match="non-public"):
            g.check_url(f"https://{bad}/x")
    g.check_url("https://good.test/x")                                    # public answer: allowed
    internal = ScopeGuard(Scope(include_hosts=["evil.test"], allow_private_ips=True), auth)
    internal.check_url("https://evil.test/x")                             # operator explicitly allowed an internal test


def test_login_refuses_invalid_certificate_unless_allowed(tmp_path):
    import shutil, ssl, subprocess
    if not shutil.which("openssl"):
        pytest.skip("openssl missing")
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt), "-subj", "/CN=localhost", "-days", "1"], check=True, capture_output=True)
    JsLogin.logins = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), JsLogin)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(str(crt), str(key))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"https://127.0.0.1:{srv.server_port}"
    cfg = AuthConfig([Account("user", "alice", "jspass-4Z!k")], base + "/auth/login", "json")
    wa = run(base, profile="active_safe", auth_cfg=cfg, crawl={"enabled": False})
    s = next(a for a in wa.assets if a["type"] == "auth_session")
    assert not s["ok"] and "certificate does not verify" in s["detail"] and JsLogin.logins == []     # nothing was sent
    ok = AuthConfig([Account("user", "alice", "jspass-4Z!k")], base + "/api/login", "json", allow_invalid_tls=True)
    wa = run(base, profile="active_safe", auth_cfg=ok, crawl={"enabled": False})
    s = next(a for a in wa.assets if a["type"] == "auth_session")
    srv.shutdown()
    assert s["ok"] and len(JsLogin.logins) == 1


# ---------------------------------------------------------------- BOLA/IDOR, anonymous API, JWT checks ---
import base64, hashlib, hmac


def _b(d): return base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).rstrip(b"=").decode()
SECRET = b"s3cret-for-test"


class ApiApp(BaseHTTPRequestHandler):
    """Single-page app + JSON API with the classic flaws: sequential ids with no ownership check, an open endpoint, a never-expiring
    token with a role claim, and a server that accepts unsigned (alg=none) tokens."""
    def log_message(self, *a): pass
    def _j(self, obj, code=200):
        body = json.dumps(obj).encode(); self.send_response(code); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)
    def _user(self):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Bearer "): return None
        try:
            hh, pp, sig = h[7:].split("."); hdr = json.loads(base64.urlsafe_b64decode(hh + "==")); pl = json.loads(base64.urlsafe_b64decode(pp + "=="))
        except Exception: return None
        if hdr.get("alg") == "none": return pl                              # THE FLAW
        good = base64.urlsafe_b64encode(hmac.new(SECRET, f"{hh}.{pp}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
        return pl if sig == good else None
    def do_GET(self):
        p = urlparse(self.path).path
        if p == "/":
            page = ("<html><title>App</title><script>const T=localStorage.getItem('t');const H=T?{Authorization:'Bearer '+T}:{};"
                    "fetch('/api/students/12',{headers:H});fetch('/api/me',{headers:H});fetch('/api/open/news',{headers:H});</script>hello</html>")
            body = page.encode(); self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body); return
        if p == "/api/open/news": return self._j({"news": ["a" * 40, "b" * 40]})
        u = self._user()
        if not u: return self._j({"error": "unauthorised"}, 401)
        m = re.fullmatch(r"/api/students/(\d+)", p)
        if m:
            n = int(m.group(1))
            return self._j({"id": n, "name": f"Student {n}", "guardian": "x" * 30}) if 1 <= n <= 50 else self._j({"error": "not found"}, 404)
        if p == "/api/me": return self._j({"me": u.get("sub")})
        self._j({"error": "nf"}, 404)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); j = json.loads(self.rfile.read(n) or b"{}")
        if self.path == "/api/login" and j.get("username") == "alice" and j.get("password") == "apipass-7Q!":
            hh, pp = _b({"alg": "HS256", "typ": "JWT"}), _b({"sub": "alice", "role": "teacher"})
            sig = base64.urlsafe_b64encode(hmac.new(SECRET, f"{hh}.{pp}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
            return self._j({"token": f"{hh}.{pp}.{sig}"})
        self._j({"error": "bad"}, 401)


@pytest.fixture
def apiapp():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), ApiApp)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.mark.skipif(not _have_browser(), reason="no headless browser available")
def test_bola_anonymous_api_and_jwt_checks(apiapp):
    cfg = AuthConfig([Account("user", "alice", "apipass-7Q!")], apiapp + "/api/login", "json")
    wa = run(apiapp, profile="advanced", auth_cfg=cfg, crawl={"enabled": True, "max_pages": 10, "max_depth": 1, "max_seconds": 40, "js": True})
    t = titles(wa)
    assert any("Possible BOLA/IDOR" in x and "/api/students/12" in x for x in t), t
    assert any("answers WITHOUT logging in" in x and "/api/open/news" in x for x in t)
    assert not any("WITHOUT logging in" in x and "/api/students" in x for x in t)       # protected endpoint is not reported as open
    assert any("never expires" in x for x in t) and any("authorisation claims: role" in x for x in t)
    assert any("UNSIGNED login token" in x for x in t)                                     # advanced profile: forged alg=none token accepted
    blob = json.dumps([f.__dict__ for f in wa.findings], default=str) + json.dumps(wa.assets, default=str)
    assert "Student 13" not in blob and "x" * 30 not in blob                                # records themselves are never stored
    assert "apipass-7Q!" not in blob


@pytest.mark.skipif(not _have_browser(), reason="no headless browser available")
def test_unsigned_token_test_needs_advanced_profile(apiapp):
    cfg = AuthConfig([Account("user", "alice", "apipass-7Q!")], apiapp + "/api/login", "json")
    wa = run(apiapp, profile="active_safe", auth_cfg=cfg, crawl={"enabled": True, "max_pages": 10, "max_depth": 1, "max_seconds": 40, "js": True})
    assert not any("UNSIGNED" in x for x in titles(wa))
    assert any("Possible BOLA/IDOR" in x for x in titles(wa))                              # read-only access checks run at active_safe
