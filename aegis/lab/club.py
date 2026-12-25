"""Second sample site: a small school-club web page with accounts, notes, imports and a snack order, in two copies.

  vulnerable : contains the flaws listed in CLUB_FLAWS, on purpose
  secure     : the same site with every flaw repaired - AEGIS must report none of them

It covers the tests that need several steps, two people, a certain option, or a password check. Dangerous parts are imitated: no database, no template engine, no YAML library and no
shell is used; the page only answers as if there were one. Standard library only, 127.0.0.1 only, invented data. NEVER expose it to a network."""
from __future__ import annotations

import html
import json
import re
import secrets
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

CLUB_FLAWS = {
    "access:bola-created:/note": "A note of one member can be read by others",
    "access:bola-write:/note": "A note of one member can be changed by others",
    "access:bola-delete:": "A note of one member can be deleted by others",
    "auth:accepts-leaked-password": "New members may choose 'password123'",
    "credentials:dump": "/members.txt lists e-mail addresses with passwords",
    "probe:sqli-login:/login": "The sign-in accepts a database condition as a name",
    "probe:sqli:/post/": "The number in /post/1 goes into a database query",
    "probe:ssti:/letter:text": "Text is run as a template, but only with mode=template",
    "ssrf:probe:/feed:url": "The server fetches any address, but only with kind=feed",
    "probe:xxe:/import": "Imported XML is read with entity expansion",
    "probe:deser:/options": "Imported YAML may ask for program objects",
    "probe:redirect:/thanks:return": "A form field decides where the browser goes next",
    "exposed:data:/status": "A status page shows the program's settings to everybody",
    "flow:client-price": "The price comes from the browser",
    "flow:negative-quantity": "A negative number of snacks lowers the bill",
    "phish:password-sent-away": "A page sends the password box to another site",
}
LEAKED = {"password123", "12345678", "qwerty123", "password", "123456789"}
PRICE = {"kuih": 3, "teh": 2}


class State:
    def __init__(self, mode):
        self.mode, self.lock = mode, threading.Lock()
        self.users = {"aina": "Harimau-Bukit-7", "badrul": "Sungai-Pahang-9"}      # invented members
        self.sessions: dict = {}
        self.notes = {1: ("aina", "Bring the paint", "Meet at the hall")}
        self.next = 2


def _page(title, body):
    return (f"<!doctype html><html><head><title>{title} - Sample art club</title></head><body><h1>{title}</h1>{body}<p><a href='/'>home</a> <a href='/notes'>notes</a> <a href='/post/1'>news</a> "
            "<a href='/letter'>letter</a> <a href='/feed'>feed</a> <a href='/import'>import</a> <a href='/options'>options</a> <a href='/snacks'>snacks</a> <a href='/thanks'>thanks</a> <a href='/login'>sign in</a> "
            "<a href='/register'>sign up</a> <a href='/status'>status</a> <a href='/members.txt'>list</a> <a href='/partner'>partner</a> <a href='/logout'>log out</a></p></body></html>")


def make_handler(st: State):
    weak = st.mode == "vulnerable"
    esc = lambda s: html.escape(str(s), quote=True)      # noqa: E731

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True                             # head and body go out as two small packets: without this every answer waits 40 ms

        def log_message(self, *a):
            pass

        def out(self, code, body, kind="text/html; charset=utf-8", extra=()):
            b = body.encode()
            self.send_response(code)
            for k, v in (("Content-Type", kind), ("Content-Length", str(len(b))), *extra):
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(b)

        def to(self, where, extra=()):
            self.out(302, "", extra=[("Location", where), *extra])

        def me(self):
            m = re.search(r"club=([0-9a-f]+)", self.headers.get("Cookie", ""))
            return st.sessions.get(m.group(1)) if m else None

        def enter(self, name):
            sid = secrets.token_hex(16)
            st.sessions[sid] = name
            self.to("/notes", [("Set-Cookie", f"club={sid}; Path=/; HttpOnly; SameSite=Lax")])

        def do_GET(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
            self.answer(u.path, q, None)

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
            self.answer(u.path, q, {} if "form-urlencoded" not in self.headers.get("Content-Type", "") else {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}, raw)

        def do_DELETE(self):
            self.out(405, "")
        do_PUT = do_PATCH = do_DELETE

        def answer(self, p, q, f, raw=""):
            fn = {"/": self.home, "/register": self.register, "/login": self.login, "/logout": self.logout, "/notes": self.notes, "/note": self.note, "/note/edit": self.edit, "/note/delete": self.remove,
                  "/letter": self.letter, "/feed": self.feed, "/import": self.imports, "/options": self.options, "/snacks": self.snacks, "/thanks": self.thanks, "/status": self.status, "/members.txt": self.members,
                  "/partner": self.partner}.get(p)
            if fn:
                return fn(q, f, raw)
            if p.startswith("/post/"):
                return self.post(p[6:])
            self.out(404, _page("Not found", ""))

        def home(self, q, f, raw):
            self.out(200, _page("Welcome", "<p>Invented data for testing only.</p>"))

        def register(self, q, f, raw):
            box = "<form method='post' action='/register'><input name='username'><input type='password' name='password'><button>Sign up</button></form>"
            if f is None:
                return self.out(200, _page("Sign up", box))
            n, pw = f.get("username", ""), f.get("password", "")
            if not n or n in st.users:
                return self.out(400, _page("Sign up", "<p>Choose another name.</p>" + box))
            if not weak and (pw.lower() in LEAKED or len(pw) < 10):                   # FLAW (vulnerable): any password is taken
                return self.out(400, _page("Sign up", "<p>This password is too common.</p>" + box))
            st.users[n] = pw
            self.enter(n)

        def login(self, q, f, raw):
            box = "<form method='post' action='/login'><input name='username'><input type='password' name='password'><button>Sign in</button></form>"
            if f is None:
                return self.out(200, _page("Sign in", box))
            n, pw = f.get("username", ""), f.get("password", "")
            if weak and re.search(r"' OR '?1'?='?1", n, re.I):                         # FLAW: as if the name were pasted into a database command
                return self.enter("aina")
            if st.users.get(n) != pw or not pw:
                return self.out(401, _page("Sign in", "<p>Wrong name or password.</p>" + box))
            self.enter(n)

        def logout(self, q, f, raw):
            m = re.search(r"club=([0-9a-f]+)", self.headers.get("Cookie", ""))
            st.sessions.pop(m.group(1) if m else "", None)
            self.to("/")

        def notes(self, q, f, raw):
            who = self.me()
            if not who:
                return self.to("/login")
            if f is not None:
                with st.lock:
                    i, st.next = st.next, st.next + 1
                    st.notes[i] = (who, f.get("title", "")[:200], f.get("text", "")[:2000])
                return self.to(f"/note?id={i}")
            mine = "".join(f"<li><a href='/note?id={i}'>{esc(t)}</a></li>" for i, (o, t, _) in st.notes.items() if o == who)
            self.out(200, _page("My notes", f"<ul>{mine}</ul><form method='post' action='/notes'><input name='title'><textarea name='text'></textarea><button>Save</button></form>"))

        def _mine(self, i):
            """The note, when this person may see it."""
            n = st.notes.get(int(i)) if str(i).isdigit() else None
            if n and (weak or n[0] == self.me()):                                     # FLAW (vulnerable): nobody asks whose note it is
                return n
            self.out(404, _page("Not found", "<p>No such note.</p>"))

        def note(self, q, f, raw):
            i = q.get("id", "")
            n = self._mine(i)
            if n:
                self.out(200, _page("Note", f"<h2>{esc(n[1])}</h2><p>{esc(n[2])}</p><form method='post' action='/note/edit'><input type='hidden' name='id' value='{i}'><input name='title' value='{esc(n[1])}'><button>Change</button></form>"
                                            f"<form method='post' action='/note/delete'><input type='hidden' name='id' value='{i}'><button>Delete</button></form>"))

        def edit(self, q, f, raw):
            i = (f or {}).get("id", "")
            n = self._mine(i)
            if n:
                st.notes[int(i)] = (n[0], f.get("title", "")[:200], n[2])
                self.to(f"/note?id={i}")

        def remove(self, q, f, raw):
            i = (f or {}).get("id", "")
            if self._mine(i):
                st.notes.pop(int(i), None)
                self.to("/notes")

        def letter(self, q, f, raw):
            box = "<form method='post' action='/letter'><textarea name='text'></textarea><select name='mode'><option value='plain'>plain</option><option value='template'>template</option></select><button>Show</button></form>"
            t = esc((f or {}).get("text", ""))
            if weak and (f or {}).get("mode") == "template":                           # FLAW: multiplication inside {{ }} is worked out, as a template engine would
                t = re.sub(r"\{\{\s*(\d{1,3})\*(\d{1,3})\s*\}\}", lambda m: str(int(m.group(1)) * int(m.group(2))), t)
            self.out(200, _page("Letter", box + f"<div>{t}</div>"))

        def feed(self, q, f, raw):
            box = "<form method='get' action='/feed'><input name='url'><select name='kind'><option value='text'>text</option><option value='feed'>feed</option></select><button>Read</button></form>"
            u = q.get("url", "")
            if weak and q.get("kind") == "feed" and re.match(r"http://(127\.0\.0\.1|172\.17\.0\.1)[:/]", u):      # FLAW: the server opens the address (the lab itself limits it to this machine)
                self._open(u)
            self.out(200, _page("Feed", box + "<p>Done.</p>"))

        @staticmethod
        def _open(u):
            try:
                urllib.request.urlopen(u, timeout=2).read(100)  # nosec B310 - lab only, http:// to this machine only (checked by the callers)
            except Exception:  # nosec B110 - the lab does not care whether somebody answered
                pass

        def imports(self, q, f, raw):
            box = "<pre>&lt;?xml version=\"1.0\"?&gt;&lt;members&gt;&lt;member&gt;&lt;name&gt;Aina&lt;/name&gt;&lt;/member&gt;&lt;/members&gt;</pre><form method='post' action='/import'><textarea name='xml'></textarea><button>Import</button></form>"
            x, said = (f or {}).get("xml", "") or (raw if f is not None else ""), ""
            if x and "<!DOCTYPE" in x and not weak:
                return self.out(400, _page("Import", "<p>Document types are not allowed.</p>" + box))
            if x:
                ent = dict(re.findall(r'<!ENTITY (\w+) "([^"]*)">', x))                # FLAW: entities are replaced, outside addresses are opened
                for u in re.findall(r'<!ENTITY \w+ SYSTEM "(http://(?:127\.0\.0\.1|172\.17\.0\.1)[^"]*)">', x):
                    self._open(u)
                names = re.findall(r"<member>(?:(?!</member>).)*?<name>([^<]*)</name>", x, re.S)
                filled = [re.sub(r"&(\w+);", lambda m: ent.get(m.group(1), ""), n) for n in names[:20]]
                said = "<ul>" + "".join(f"<li>{esc(n)}</li>" for n in filled) + "</ul>"
            self.out(200, _page("Import", box + said))

        def options(self, q, f, raw):
            y = (f or {}).get("yaml", "")
            m = re.search(r"!!python/object/apply:time\.sleep \[(\d)\]", y)
            if weak and m:                                                             # FLAW: as if yaml.load() built the object
                time.sleep(min(int(m.group(1)), 3))
            self.out(200, _page("Options", "<form method='post' action='/options'><textarea name='yaml' placeholder='YAML'></textarea><button>Load</button></form>" + ("<p>Loaded.</p>" if f else "")))

        def snacks(self, q, f, raw):
            box = "".join(f"<form method='post' action='/snacks'><input type='hidden' name='item' value='{n}'><input type='hidden' name='price' value='{c}'><input type='number' name='quantity' value='1'><button>Order {n}</button></form>" for n, c in PRICE.items())
            said = ""
            if f:
                item = f.get("item", "")
                num = lambda v: float(v) if re.fullmatch(r"-?\d{1,6}(\.\d\d?)?", v or "") else 0.0      # noqa: E731
                price, qty = (num(f.get("price")) if weak else PRICE.get(item, 0)), num(f.get("quantity", "1"))      # FLAW: the price comes from the form
                if item not in PRICE or not weak and qty < 1:                          # FLAW: minus three snacks are accepted
                    return self.out(400, _page("Snacks", "<p>Order not possible.</p>" + box))
                said = f"<p>Ordered {qty:g} {esc(item)} at RM {price:.2f}. Total: RM {price * qty:.2f}</p>"
            self.out(200, _page("Snacks", said + box))

        def thanks(self, q, f, raw):
            if f is None:
                return self.out(200, _page("Thanks", "<form method='post' action='/thanks'><input name='word'><input type='hidden' name='return' value='/'><button>Send</button></form>"))
            w = f.get("return") or "/"
            self.to(w if weak or re.match(r"^/(?![/\\])", w) else "/")                 # FLAW: any address is taken

        def post(self, n):
            n = unquote(n)
            m = re.fullmatch(r"(\d+)(?: AND (\d+)=(\d+))?", n)
            ok = m and m.group(1) == "1" and (m.group(2) is None or weak and m.group(2) == m.group(3))      # FLAW: the condition after the number is worked out, as a database would
            self.out(200 if ok else 404, _page("News", "<p>The exhibition opens on Friday. Everybody is welcome.</p>") if ok else _page("Not found", ""))

        def status(self, q, f, raw):
            self.out(200, json.dumps({"ok": True, **({"debug": True, "database": "club", "db_user": "club", "secret_key": "sample-not-a-real-key-41"} if weak else {})}), "application/json")

        def members(self, q, f, raw):
            if not weak:
                return self.out(404, "")
            self.out(200, "".join(f"member{i}@bench.test:Sample-Pass-{i * 37}\n" for i in range(1, 9)), "text/plain")      # FLAW: a leaked list (invented)

        def partner(self, q, f, raw):
            act = "https://collect.aegis-sample.invalid/in" if weak else "/login"      # FLAW: the password goes to another site
            self.out(200, _page("Partner sign-in", f"<form method='post' action='{act}'><input name='username'><input type='password' name='password'><button>Go</button></form>"))

    return H


def make_club(mode: str = "vulnerable", port: int = 0) -> ThreadingHTTPServer:
    if mode not in ("vulnerable", "secure"):
        raise ValueError("mode must be vulnerable or secure")
    st = State(mode)
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(st))
    srv.state = st
    srv.daemon_threads = True
    return srv


def scan_club(mode: str, js: bool = False, write: bool = True):
    """Scan one copy with two invented members. -> (auditor, server)"""
    import asyncio
    from ..modules.auth import Account, AuthConfig
    from ..modules.web import WebAuditor
    from ..scope import Authorisation, Scope, ScopeGuard
    srv = make_club(mode)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        g = ScopeGuard(Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=500),
                       Authorisation("AEGIS self test", "Sample club authorisation SELFTEST for the built-in lab", time.time() + 3600, "advanced", advanced_approved=True))
        cfg = AuthConfig([Account(n, n, p) for n, p in srv.state.users.items()], base + "/login", "form", manifest={"disposable": True}, write_approved=write)
        return asyncio.run(WebAuditor(g, base, "advanced", crawl={"enabled": True, "max_pages": 30, "max_depth": 2, "max_seconds": 60, "js": js}, auth_cfg=cfg).run()), srv
    finally:
        srv.shutdown()
