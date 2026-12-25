"""AEGIS sample lab: a small school-records web app with SAMPLE users and documents, in two modes.

  vulnerable : contains known, deliberate flaws (the answer key is LAB_FLAWS below)
  secure     : the same app with every flaw fixed - AEGIS must report none of them (false-positive check)

Pure standard library, listens on 127.0.0.1 only, all data is invented and lives in memory (POST /__lab/reset restores it).
NEVER expose this to a network: it is vulnerable on purpose.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import html
import urllib.parse
import json
import re
import secrets
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

SEED = json.loads((Path(__file__).parent / "seed.json").read_text())
JWT_SECRET = b"lab-secret-not-for-real-use"

# The answer key: what AEGIS must find in `vulnerable` mode (rule-id prefix -> description). In `secure` mode none may be found.
LAB_FLAWS = {
    "access:bola-confirmed": "Any user can READ another user's document (/api/documents/<id>, /graphql, /download/<id>) and a normal user can call the admin API (/api/admin/users)",
    "access:write-bola": "Any user can CHANGE another user's document (PUT /api/documents/<id>)",
    "access:delete-bola": "Any user can DELETE another user's document",
    "access:mass-assignment": "PATCH /api/me accepts the 'role' field (privilege escalation)",
    "access:csrf-confirmed": "Cookie-authenticated writes are accepted from a foreign Origin without a token",
    "jwt:none-accepted": "Server accepts an unsigned (alg none) token",
    "jwt:no-exp": "Tokens never expire",
    "auth:enumeration": "Login says 'no such user' vs 'wrong password'",
    "ssrf:callback": "POST /api/fetch makes the server request any URL",
    "probe:sqli-login": "A quote in the login name prints a database error",
    "access:mass-assignment:registration": "POST /api/register accepts the 'role' field (anyone can register as admin)",
    "dirlist:/ftp": "/ftp/ is a browsable folder listing",
    "cors:wildcard": "Access-Control-Allow-Origin: * on every answer",
    "probe:reflect:/lookup": "/lookup (GET form, action='#', only runs when its button is sent) reflects the value unescaped",
    "jwt:weak-secret": "login tokens are signed with the guessable secret 'secret'",
    "probe:cmdi:/tools": "POST /tools (form field 'host') passes the value to a shell",
    "probe:traversal": "/view?file= returns files outside its folder",
    "probe:cmdi": "/ping?host= passes the value to a shell",
    "ssrf:probe": "/preview?url= makes the server fetch any address",
    "xss:runtime": "/search reflects input unescaped; /dom writes the URL fragment into the page (DOM-XSS)",
}


def _b64(d: bytes) -> str:
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class State:
    def __init__(self, mode: str):
        self.mode = mode
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        with self.lock:
            self.users = {u["id"]: copy.deepcopy(u) for u in SEED["users"]}
            self.docs = {d["id"]: copy.deepcopy(d) for d in SEED["documents"]}
            self.sessions: dict[str, int] = getattr(self, 'sessions', {})        # a data reset keeps logins alive

    def by_name(self, name):
        return next((u for u in self.users.values() if u["username"] == name), None)


HOME = """<!doctype html><html><head><title>AEGIS sample school lab (SAMPLE DATA)</title></head><body>
<h1>Sample school records (lab)</h1><p>Invented data. <a href="/search?q=hello">search</a> <a href="/dom">dom page</a> <a href="/go?next=/">go</a> <a href="/view?file=notes.txt">view</a> <a href="/tools">tools</a> <a href="/lookup">lookup</a> <a href="/settings?enable_filter=on">enable filter</a> <a href="/ping?host=localhost">ping</a> <a href="/preview?url=http://example.invalid/">preview</a></p>
<pre id="out">loading...</pre>
<script>
const T=localStorage.getItem('token');const H=T?{Authorization:'Bearer '+T}:{};
fetch('/api/me',{headers:H,credentials:'same-origin'}).then(r=>r.json()).then(j=>{document.getElementById('out').textContent=JSON.stringify(j)});
fetch('/api/documents',{headers:H,credentials:'same-origin'});fetch('/api/documents/1',{headers:H,credentials:'same-origin'});fetch('/api/open/news');
</script></body></html>"""

OPENAPI = {"openapi": "3.0.0", "info": {"title": "Sample school lab API", "version": "1"}, "paths": {
    "/api/me": {"get": {"security": [{"cookieAuth": []}]}, "patch": {"security": [{"cookieAuth": []}]}},
    "/api/documents": {"get": {"security": [{"cookieAuth": []}]}},
    "/api/documents/{id}": {"get": {"security": [{"cookieAuth": []}]}, "put": {"security": [{"cookieAuth": []}]}, "delete": {"security": [{"cookieAuth": []}]}},
    "/api/admin/users": {"get": {"security": [{"cookieAuth": []}]}},
    "/api/open/news": {"get": {}}, "/api/fetch": {"post": {}}}}


def make_handler(st: State):
    secure = st.mode == "secure"

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True                             # head and body go out as two small packets: without this every answer waits 40 ms
        def log_message(self, *a): pass

        # ---- helpers
        def _send(self, code, body, ctype="application/json", extra=()):
            b = body if isinstance(body, bytes) else (json.dumps(body) if not isinstance(body, str) else body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text/") or ctype == "application/json" else ""))
            self.send_header("Content-Length", str(len(b)))
            if not secure:
                self.send_header("Access-Control-Allow-Origin", "*")                                  # FLAW: any site may read answers
            if secure:
                self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'"); self.send_header("Referrer-Policy", "no-referrer")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(b)

        def _json(self):
            n = int(self.headers.get("Content-Length") or 0)
            try:
                return json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return {}

        def _jwt(self, user):
            h = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
            pl = {"sub": user["username"], "uid": user["id"], "role": user["role"]}
            if secure:
                pl.update({"iat": int(time.time()), "exp": int(time.time()) + 900})
            p = _b64(json.dumps(pl).encode())
            return f"{h}.{p}." + _b64(hmac.new((b"secret" if not secure else JWT_SECRET), f"{h}.{p}".encode(), hashlib.sha256).digest())

        def _auth(self):
            """-> (user, via) ; via is 'bearer' or 'cookie'"""
            a = self.headers.get("Authorization", "")
            if a.startswith("Bearer "):
                try:
                    h, p, sig = a[7:].split(".")
                    hdr, pl = json.loads(_unb64(h)), json.loads(_unb64(p))
                    if hdr.get("alg") == "none" and not secure:
                        return st.users.get(pl.get("uid")), "bearer"                       # FLAW: unsigned token accepted
                    good = _b64(hmac.new((b"secret" if not secure else JWT_SECRET), f"{h}.{p}".encode(), hashlib.sha256).digest())
                    if hdr.get("alg") == "HS256" and hmac.compare_digest(sig, good) and (not secure or pl.get("exp", 0) > time.time()):
                        return st.users.get(pl.get("uid")), "bearer"
                except Exception:
                    pass
                return None, ""
            m = re.search(r"(?:^|;\s*)sid=([0-9a-f]+)", self.headers.get("Cookie", ""))
            if m and m.group(1) in st.sessions:
                return st.users.get(st.sessions[m.group(1)]), "cookie"
            return None, ""

        def _csrf_ok(self, via):
            if not secure or via != "cookie":
                return True                                                                # FLAW (vulnerable mode): no Origin check
            o = self.headers.get("Origin")
            return o is None or o == f"http://{self.headers.get('Host')}"

        def _need(self, write=False):
            u, via = self._auth()
            if not u:
                self._send(401, {"error": "login required"}); return None
            if write and not self._csrf_ok(via):
                self._send(403, {"error": "bad origin"}); return None
            return u

        def _can(self, u, d):
            return (not secure) or u["role"] == "admin" or d["owner"] == u["id"]               # FLAW (vulnerable): no ownership check

        def _public_user(self, u):
            return {k: u[k] for k in ("id", "username", "role", "nickname")}

        # ---- routing
        def do_GET(self): self._route("GET")
        def do_POST(self): self._route("POST")
        def do_PUT(self): self._route("PUT")
        def do_PATCH(self): self._route("PATCH")
        def do_DELETE(self): self._route("DELETE")

        def _route(self, m):
            u = urlparse(self.path); p = u.path; q = parse_qs(u.query)
            if p == "/__lab/reset" and m == "POST":
                st.reset(); return self._send(200, {"reset": True})
            if p == "/" and m == "GET": return self._send(200, HOME, "text/html")
            if p == "/openapi.json": return self._send(200, OPENAPI)
            if p == "/api/open/news": return self._send(200, {"news": ["Sports day on Friday (sample)", "Library closed Monday (sample)"]})
            if p == "/api/login" and m == "POST": return self._login()
            if p == "/api/register" and m == "POST":
                j = self._json(); nid = max(st.users) + 1
                role = j.get("role", "user") if not secure else "user"                               # FLAW (vulnerable): the role field is accepted
                st.users[nid] = {"id": nid, "username": str(j.get("username", f"user{nid}")), "password": str(j.get("password", "x")), "role": role, "nickname": ""}
                return self._send(201, {"data": {"id": nid, "username": st.users[nid]["username"], "role": role}})
            if p in ("/ftp", "/ftp/") and m == "GET":
                if secure: return self._send(404, {"error": "not found"})
                return self._send(200, "<html><head><title>listing directory /ftp</title></head><body><ul><li>acquisitions.md</li><li>sample-notes.txt</li></ul></body></html>", "text/html")  # FLAW: folder listing
            if p == "/api/me":
                usr = self._need(write=m != "GET")
                if not usr: return
                if m == "GET": return self._send(200, self._public_user(usr))
                if m == "PATCH":
                    j = self._json()
                    for k, v in j.items():
                        if k in ("id", "username") or (secure and k != "nickname"): continue  # FLAW (vulnerable): mass assignment of 'role' etc.
                        usr[k] = v
                    return self._send(200, self._public_user(usr))
            if p == "/api/documents" and m == "GET":
                usr = self._need()
                if not usr: return
                return self._send(200, [{"id": d["id"], "title": d["title"]} for d in st.docs.values() if usr["role"] == "admin" or d["owner"] == usr["id"]])
            mm = re.fullmatch(r"/api/documents/(\d+)", p)
            if mm:
                usr = self._need(write=m != "GET")
                if not usr: return
                d = st.docs.get(int(mm.group(1)))
                if not d or not self._can(usr, d): return self._send(404 if not d else 403, {"error": "not found" if not d else "forbidden"})
                if m == "GET": return self._send(200, {"id": d["id"], "title": d["title"], "body": d["body"], "ownerId": d["owner"]})
                if m in ("PUT", "PATCH"):
                    j = self._json()
                    for k in ("title", "body"):
                        if k in j and isinstance(j[k], str): d[k] = j[k][:500]
                    return self._send(200, {"id": d["id"], "title": d["title"]})
                if m == "DELETE":
                    del st.docs[d["id"]]; return self._send(200, {"deleted": d["id"]})
            mm = re.fullmatch(r"/download/(\d+)", p)
            if mm and m == "GET":
                d = st.docs.get(int(mm.group(1)))
                usr, _ = self._auth()
                if not d or (secure and not (usr and self._can(usr, d))): return self._send(404, {"error": "not found"})
                return self._send(200, f"{d['title']}\n\n{d['body']}\n", "text/plain")            # FLAW (vulnerable): downloads need no login
            if p == "/api/admin/users" and m == "GET":
                usr = self._need()
                if not usr: return
                if secure and usr["role"] != "admin": return self._send(403, {"error": "forbidden"})
                return self._send(200, [self._public_user(x) for x in st.users.values()])
            if p == "/graphql" and m == "POST": return self._graphql()
            if p == "/api/fetch" and m == "POST": return self._fetch()
            if p == "/search" and m == "GET":
                s = q.get("q", [""])[0]
                return self._send(200, f"<html><body>Results for: {html.escape(s) if secure else s}</body></html>", "text/html")   # FLAW: reflected XSS
            if p == "/settings" and m == "GET":
                st.toggled = True                                    # a GET link that changes a setting: a scanner must never follow it
                return self._send(200, "<html><body>setting changed</body></html>", "text/html")
            if p == "/lookup" and m == "GET":
                v = q.get("q", [""])[0] if "go" in q else ""
                shown = html.escape(v) if secure else v                                                # FLAW: reflected, but only when the button field is present
                return self._send(200, f"<html><body><form action='#' method='GET'><input type='text' name='q'><input type='submit' name='go' value='Go'></form><p>{shown}</p></body></html>", "text/html")
            if p == "/tools" and m == "GET":
                return self._send(200, "<html><body><form method='post' action='/tools'><input name='host' value=''><input type='submit' name='go' value='Run'></form></body></html>", "text/html")
            if p == "/tools" and m == "POST":
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0)).decode("utf-8", "ignore")
                h = urllib.parse.parse_qs(raw).get("host", [""])[0]
                mm = None if secure else re.search(r"echo\s+(\S+?)\$\(\((\d+)\*(\d+)\)\)", h)       # FLAW: form value reaches a (simulated) shell
                out = f"{mm.group(1)}{int(mm.group(2)) * int(mm.group(3))}" if mm else "ok"
                return self._send(200, f"<html><body><pre>{html.escape(out)}</pre></body></html>", "text/html")
            if p == "/view" and m == "GET":
                f = q.get("file", [""])[0]
                if secure or not re.search(r"(\.\./|^/)", f): return self._send(200, "<html><body>Lab notes: nothing to see.</body></html>", "text/html")
                return self._send(200, "<pre>root:x:0:0:root:/root:/bin/sh</pre>", "text/html")             # FLAW: path traversal (simulated file content)
            if p == "/ping" and m == "GET":
                h = q.get("host", [""])[0]
                mm = None if secure else re.search(r"echo\s+(\S+?)\$\(\((\d+)\*(\d+)\)\)", h)       # FLAW: value reaches a (simulated) shell
                out = f"{mm.group(1)}{int(mm.group(2)) * int(mm.group(3))}" if mm else "pong"
                return self._send(200, f"<html><body><pre>{html.escape(out)}</pre></body></html>", "text/html")
            if p == "/preview" and m == "GET":
                u = q.get("url", [""])[0]
                if not secure and u.startswith("http://127.0.0.1"):                                       # FLAW: server fetches any address (only loopback is really contacted in the lab)
                    try:
                        urllib.request.urlopen(u, timeout=3).read(100)  # nosec B310 - lab only, http://127.0.0.1 prefix checked above
                    except Exception:
                        pass
                return self._send(200, "<html><body>preview done</body></html>", "text/html")
            if p == "/go" and m == "GET":
                nxt = q.get("next", ["/"])[0]
                if secure and not re.match(r"^/(?!/)", nxt): nxt = "/"
                return self._send(302, "", extra=[("Location", nxt)])                              # FLAW: open redirect
            if p == "/dom" and m == "GET":
                sink = "el.textContent=location.hash.slice(1)" if secure else "el.innerHTML=decodeURIComponent(location.hash.slice(1))"   # FLAW: DOM-XSS
                return self._send(200, f"<html><body><div id=x></div><script>var el=document.getElementById('x');{sink}</script></body></html>", "text/html")
            if p.startswith("/api/"): return self._send(404, {"error": "not found"})
            if m == "GET": return self._send(200, HOME, "text/html")                               # single-page-app catch-all (must NOT be reported as a finding)
            return self._send(404, {"error": "not found"})

        def _login(self):
            j = self._json(); u = st.by_name(str(j.get("username", "")))
            if "'" in str(j.get("username", "")) and not secure:                                    # FLAW: SQL error text reaches the visitor
                return self._send(500, {"error": "SQLITE_ERROR: unrecognized token: \"'\""})
            if not u:
                return self._send(401, {"error": "invalid credentials" if secure else "no such user"})          # FLAW: account enumeration
            if not hmac.compare_digest(u["password"], str(j.get("password", ""))):
                return self._send(401, {"error": "invalid credentials" if secure else "wrong password"})
            sid = secrets.token_hex(16); st.sessions[sid] = u["id"]
            ck = f"sid={sid}; Path=/; HttpOnly" + ("; SameSite=Strict" if secure else "")
            return self._send(200, {"token": self._jwt(u), "user": self._public_user(u)}, extra=[("Set-Cookie", ck)])

        def _graphql(self):
            j = self._json(); qs = str(j.get("query", ""))
            if "__schema" in qs:
                return self._send(200, {"errors": [{"message": "introspection disabled"}]}) if secure else self._send(200, {"data": {"__schema": {"queryType": {"name": "Query"}}}})
            m = re.search(r"document\s*\(\s*id\s*:\s*(\d+)\s*\)", qs)
            usr, _ = self._auth()
            if not m: return self._send(200, {"errors": [{"message": "unknown query"}]})
            d = st.docs.get(int(m.group(1)))
            if (secure and not usr) or not d or not self._can(usr or {"role": "x", "id": -1}, d):
                return self._send(200, {"data": {"document": None}, "errors": [{"message": "forbidden"}]})
            return self._send(200, {"data": {"document": {"id": d["id"], "title": d["title"], "body": d["body"]}}})

        def _fetch(self):
            usr = self._need(write=True)
            if not usr: return
            target = str(self._json().get("url", ""))
            if secure and urlparse(target).hostname not in ("example.com",):
                return self._send(400, {"error": "host not allowed"})
            try:                                                                                   # FLAW (vulnerable): server-side request to any URL
                with urllib.request.urlopen(target, timeout=4) as r:                               # nosec B310 - deliberate lab flaw
                    return self._send(200, {"status": r.status, "bytes": len(r.read(2000))})
            except Exception as e:
                return self._send(200, {"error": type(e).__name__})

    return H


def make_server(mode: str = "vulnerable", port: int = 0) -> ThreadingHTTPServer:
    if mode not in ("vulnerable", "secure"):
        raise ValueError("mode must be vulnerable or secure")
    st = State(mode)
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(st))
    srv.state = st
    srv.daemon_threads = True
    return srv


def serve(mode: str, port: int):
    srv = make_server(mode, port)
    print(f"AEGIS lab ({mode}) on http://127.0.0.1:{srv.server_port}  - SAMPLE DATA, vulnerable on purpose, local only. Ctrl+C to stop.")
    print("Sample logins (invented):", ", ".join(f"{u['username']} / {u['password']}" for u in SEED["users"]))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
