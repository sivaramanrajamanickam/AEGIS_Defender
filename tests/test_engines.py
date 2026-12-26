"""One small program in a careless and a careful copy, for the engines that read hints, change tokens and ask a shared cache."""
import asyncio
import json
import re
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from aegis.modules import access, crawler, deep, probes, seedchecks, stateful, tokenlab, tokens, web
from aegis.modules.auth import Account, AuthConfig
from tests.test_crawl_auth import guard

SECRET = "only-for-this-test"                                          # gitleaks:allow


def answer(text, kind="text/html"):
    return types.SimpleNamespace(text=text, content=text.encode(), status_code=200, headers={"content-type": kind}, is_redirect=False, url="http://t/x")


class Shop(BaseHTTPRequestHandler):
    weak = True
    kept: dict = {}

    def log_message(self, *a): pass

    def send(self, code, body, kind="application/json", extra=()):
        body = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code)
        for k, v in (("Content-Type", kind), ("Content-Length", str(len(body))), *extra):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(p.query).items()}
        if p.path == "/api":
            do = q.get("action", "products")
            if do == "products":
                return self.send(200, {"data": ["lamp"]})
            if do == "config" and self.weak:
                return self.send(200, {"database": "shop", "host": "db1", "admin_email": "a@shop.test", "db_password": "Winter-2041x"})
            return self.send(200, {"message": "Invalid action", "available_actions": ["products", "secrets", "config"]})
        if p.path == "/logout":
            to = q.get("redirect", "/")
            return self.send(302, "", extra=[("Location", to if self.weak or re.fullmatch(r"/[\w/]*", to) else "/")])
        if p.path == "/internal/status":
            ip = self.headers.get("X-Forwarded-For", "127.0.0.1") if self.weak else "127.0.0.1"
            return self.send(200, {"internal": "status of all services"}) if ip == "127.0.0.1" else self.send(403, {"error": "no"})
        if p.path == "/":
            return self.send(200, "<title>Lamp shop of the test</title><a href='/api'>API</a> <a href='/internal/status'>Status</a> <a href='/logout'>Log out</a>"
                                  "<script>function f(){location.href='/preview#'+1}</script>", "text/html")
        if p.path == "/preview":
            return self.send(200, "<title>Preview</title><div id=a></div>", "text/html")
        self.send(404, "none", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        tok = self.headers.get("Authorization", "")[7:]
        try:
            head, claims, _ = access.decode_jwt(tok)
            good = tokens.hs(head, tok.split(".")[1], SECRET.encode()) == tok
        except Exception:  # noqa: BLE001
            good, claims = False, {}
        if not good:
            return self.send(401, {"error": "sign in"})
        self.send(200, {"ok": 1}) if self.weak or "orders:write" in claims.get("scope", "") else self.send(403, {"error": "scope"})


@pytest.fixture(params=[True, False], ids=["careless", "careful"])
def shop(request):
    kind = type("S", (Shop,), {"weak": request.param})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), kind)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield request.param, f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_hints_log_out_and_internal_pages(shop):
    weak, base = shop
    w = asyncio.run(web.WebAuditor(guard(), base, "advanced", crawl={"enabled": True, "max_pages": 12, "max_depth": 2, "max_seconds": 20}, auth_cfg=AuthConfig([], write_approved=True, manifest={"disposable": True})).run())
    got = {f.rule_id for f in w.findings if f.rule_id.startswith(("api:sensitive:", "probe:redirect:", "access:ip-spoof"))}
    assert got == ({"api:sensitive:/api:action=config", "probe:redirect:/logout:redirect", "access:ip-spoof:/internal/status"} if weak else set())
    assert base + "/preview" in w.crawl_res.pages                         # only a script opens it


def test_changed_scope_is_noticed_on_an_api_without_any_page(shop):
    weak, base = shop
    tok = tokens.hs({"typ": "JWT", "alg": "HS256"}, tokens.enc({"sub": "u1", "iat": 1, "exp": 4102444800, "scope": "orders:write"}), SECRET.encode())
    cfg = AuthConfig([Account("u1", bearer=tok)], write_approved=True, token_secret=SECRET, manifest={"disposable": True})
    seeds = [{"method": "POST", "path": "/orders", "params": ["item"]}]
    w = web.WebAuditor(guard(), base, "advanced", crawl={"enabled": True, "max_pages": 3, "max_depth": 1, "max_seconds": 10, "seeds": seeds}, auth_cfg=cfg)
    asyncio.run(w.run())
    assert any(f.rule_id.startswith("jwt:scope-ignored") for f in w.findings) is weak
    assert w._auth, "the token works for orders, so the account counts as signed in"


def test_words_and_names_that_answers_offer():
    assert seedchecks.offered_words('{"available_actions":["products","secrets"]}') == ["products", "secrets"]
    assert seedchecks.offered_words("action must be one of: list, show or info") == ["list", "show", "info"]
    assert deep.asked_names(answer("Missing url parameter")) == ["url"] and deep.asked_names(answer('{"error":"Missing parameter: id"}')) == ["id"]
    assert deep.asked_names(answer("file parameter is required")) == ["file"] and deep.asked_names(answer("Welcome to our shop")) == []


def test_pages_and_forms_that_only_scripts_know():
    res = crawler.CrawlResult()
    code = """const form = document.createElement('form'); form.method = 'POST'; form.action = '/filter';
      const a = document.createElement('input'); a.name = 'sort'; form.appendChild(a); form.submit();
      function go(){ location.href = '/preview#' + x; }"""
    stateful.mine_scripts(res, "http://t", [("http://t/list", code)])
    assert [(f["method"], f["action_url"], [x["name"] for x in f["inputs"]]) for f in res.forms] == [("post", "http://t/filter", ["sort"])]
    assert "http://t/preview" in res.param_urls


def test_only_internal_addresses_prove_a_fetch(monkeypatch):
    class Sock:
        def __init__(self, *a): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def connect(self, a): pass
        def getsockname(self): return ("198.51.100.9", 1)
    import socket
    monkeypatch.setattr(socket, "socket", Sock)
    assert probes._Listener.addresses() == ["127.0.0.1", "172.17.0.1"]


def test_export_button_hands_out_numbered_records():
    res = crawler.CrawlResult()
    res.forms = [{"method": "get", "action_url": "http://t/export", "inputs": [{"name": "project_id", "type": "hidden", "value": "7"}, {"name": "format", "type": "select", "value": "", "options": ["json"]}]},
                 {"method": "get", "action_url": "http://t/search", "inputs": [{"name": "q", "type": "text", "value": ""}]}]
    (u, (path, num)), = access.form_links(res).items()
    assert path == "/export" and num == "7" and "project_id=7" in unquote(u) and "format=json" in u


def test_loose_and_small_keys():
    assert tokenlab.cube_root(27 ** 3) == 27
    cert = tokenlab.certificate(2 ** 1024 + 643, 65537)
    assert cert[:1] == b"\x30"                                          # a DER sequence


def test_a_site_that_does_not_answer_is_not_a_clean_site(capsys):
    from aegis import cli
    w = asyncio.run(web.WebAuditor(guard(), "http://127.0.0.1:9", "advanced").run())
    assert [f.rule_id for f in w.findings] == ["coverage:unreachable"]
    assert cli.unanswered([f.to_dict() for f in w.findings]) == 3 and "NOT ASSESSED" in capsys.readouterr().err and cli.unanswered([]) == 0


def test_reports_never_share_one_file():
    from aegis.cli import beside
    assert beside("a.html", ".json") == "a.json" and beside("a", ".json") == "a.json" and beside("a", ".csv") != beside("a", ".json")


def test_browser_and_requests_carry_one_name():
    from aegis.modules import auth, jscrawl
    assert jscrawl.crawler_ua() == auth.UA == web.UA                     # some sites end a session that comes from another browser


def test_a_switch_is_never_tested():
    res = crawler.CrawlResult()
    res.pages = {"http://t/security?phpids=on": {}, "http://t/list?q=1": {}}
    res.params["http://t/set"].update({"enable_filter", "name"})
    assert set(probes.targets(res)) == {("http://t/list?q=1", "q"), ("http://t/set", "name")}
    assert crawler.UNSAFE_URL.search("http://t/security?phpids=on") and not crawler.UNSAFE_URL.search("http://t/list?q=1")


def test_a_plain_word_as_password_does_not_spoil_the_report():
    from aegis.modules.auth import scrub, shows_secret
    own = "accepts 3 of 3 commonly leaked passwords; auth:accepts-leaked-password:/register"
    assert scrub(own, ["password"]) == own and not shows_secret(own, "password")
    for shown in ("login=a&password=password&x=1", '{"password": "password"}', '{\\"pw\\": \\"password\\"}'):
        assert shows_secret(shown, "password") and not shows_secret(scrub(shown, ["password"]), "password")
    assert scrub("the word S3cr3t-pass anywhere", ["S3cr3t-pass"]) == "the word [REDACTED] anywhere"


def test_firebase_key_is_public_by_design_but_other_keys_are_not():
    from aegis.modules import apiexpo
    key = "AIza" + "x" * 35
    assert apiexpo.public_by_design(key, '{"apiKey": "%s", "authDomain": "demo.firebaseapp.com"}' % key)
    assert not apiexpo.public_by_design(key, 'maps("%s")' % key) and not apiexpo.public_by_design("sk_live_" + "1" * 24, "authDomain")


def test_leak_check_finds_real_values_and_not_own_sentences():
    from aegis.models import Finding
    from aegis.modules.auth import Account
    from bench.run_bench import leaks
    def f(text):
        return [Finding(title="t", category="c", severity="low", asset="a", source="s", rule_id="crawl:x", evidence=text)]
    accounts = [Account("a", "a", "password"), Account("b", "b", "", bearer="tok-12345")]
    assert leaks(f("password input on an http:// page"), accounts) == []
    assert leaks(f("sent login=a&password=password"), accounts) == ["crawl.evidence"] == leaks(f("header tok-12345 seen"), accounts)


def test_blind_sql_test_works_on_fast_and_slow_servers():
    """SQLite can only compute, not wait: the same payload takes 1.2 s on a fast machine and 4 s on a slow one."""
    import re as _re

    def server(per_row, noise=0.0):
        async def send(v):
            if "RANDOMBLOB(1000" in v and per_row:
                await asyncio.sleep(per_row * len(_re.findall(r"SELECT \d", v.split("FROM (", 1)[1])))
            elif "RANDOMBLOB(1000" in v:
                await asyncio.sleep(noise)
        return send
    assert asyncio.run(probes.timed_probe(server(0.24)))[0] == "sqli"
    assert asyncio.run(probes.timed_probe(server(0.6)))[0] == "sqli"
    assert asyncio.run(probes.timed_probe(server(0, noise=1.2))) is None          # slow, but not slower with more work: chance, not injection


def test_tests_that_change_the_target_need_the_disposable_mark():
    from aegis.adapters.tools import NucleiKev
    n = NucleiKev()
    assert "intrusive" in n.command("u", "o", 5, "advanced")[-1]          # the advanced profile alone is not enough
    n.writes = True
    assert "intrusive" not in n.command("u", "o", 5, "advanced")[-1] and "intrusive" in n.command("u", "o", 5, "active_safe")[-1]


def test_rocketmq_names_its_version():
    import socket
    import threading
    from aegis.modules.wire import rocketmq_version
    srv = socket.create_server(("127.0.0.1", 0))

    def serve():
        c, _ = srv.accept()
        c.recv(1000)
        c.sendall(b'\0\0\0\x60\0\0\0\x10{"code":0}{"table":{"brokerVersionDesc":"V5_1_0","x":"1"}}')
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    assert rocketmq_version("127.0.0.1", srv.getsockname()[1]) == "5.1.0"
    srv.close()
    assert rocketmq_version("127.0.0.1", 9) == ""


def test_addresses_that_change_data_are_never_called():
    """The site's script names removeStaff and resetMarks. On an ordinary site neither may get a request, however it is found."""
    import json as _json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from aegis.modules import careful
    asked = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            if self.path.startswith("/api/school/getStudents"):
                body, kind = _json.dumps([{"id": i, "name": f"Sample {i}", "class": "1A", "gender": "x"} for i in range(5)]), "application/json"
            elif self.path == "/app.js":
                body, kind = 'f("/api/school/getStudents");f("/api/school/removeStaff");f("/api/prefect/resetMarks");f("/api/admin/changeUserPassword");f("/api/library/newBook")', "text/javascript"
            elif self.path == "/":
                body, kind = '<html><script src="/app.js"></script></html>', "text/html"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.end_headers()
            self.wfile.write(body.encode())
        do_POST = do_HEAD = do_OPTIONS = do_GET

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    w = asyncio.run(web.WebAuditor(guard(), f"http://127.0.0.1:{srv.server_address[1]}", "advanced", crawl={"enabled": True, "max_pages": 5}).run())
    srv.shutdown()
    assert not [p for p in asked if careful.changes_data(p.split("?")[0])]
    note = next(c for c in w.checks if c.id == "data-changing-addresses")
    assert "removeStaff" in note.detail and "resetMarks" in note.detail
    f = next(f for f in w.findings if f.rule_id == "api:personal:/api/school/getStudents")
    assert f.severity == "high" and "Sample" not in f.evidence
    assert next(a for a in w.assets if a["type"] == "request_log")["rows"]


def test_words_that_change_data():
    from aegis.modules import apiexpo
    from aegis.modules.careful import changes_data as c
    assert all(c(p) for p in ("/api/school/removeStaff", "/api/v1/users/delete", "/rest/user/reset-password", "/api/book/newBook", "/api/upload"))
    assert not any(c(p) for p in ("/api/school/getStaff", "/api/news", "/api/address", "/api/report", "/api/settings", "/edit-profile", "/api/management", "/api/returns"))
    goods = '[{"id":1,"name":"Pen","picture":"a.png"},{"id":2,"name":"Book","picture":"b.png"},{"id":3,"name":"Bag","picture":"c.png"}]'
    assert apiexpo.people(goods, "/api/products")[0] == 0 and apiexpo.people(goods, "/api/getStaff")[0] == 3


def test_saved_text_is_found_when_the_site_runs_as_several_copies():
    """Four copies, each with its own memory, answer in turn: the record sits in one of them."""
    import asyncio
    from types import SimpleNamespace as NS
    from aegis.modules import stateful
    st = stateful.Stateful.__new__(stateful.Stateful)
    st.__dict__.update(aud=NS(base="http://127.0.0.1:1", host="127.0.0.1"), n=0, rules=set(), out=[], notes=[])
    page, form = "http://127.0.0.1:1/c", {"action_url": "http://127.0.0.1:1/c", "page": "http://127.0.0.1:1/c", "method": "post", "inputs": [{"name": "body", "type": "text"}]}
    st.sources = [("visitor", None, NS(texts={}, pages={}, api_urls=[], path_templates=()))]
    copies, turn = [[], [], [], []], [0]

    def answer(text=""):
        return NS(status_code=200, text=text, url=page, headers={"content-type": "text/html"})

    async def submit(cl, f, values, plain, **kw):
        copies[3].append(values["body"])
        return answer()

    async def req(cl, url, method="GET", **kw):
        turn[0] += 1
        return answer("".join(copies[turn[0] % 4]))

    async def nothing(seen):
        return None
    st.submit, st.req, st.ownership, st.forms, st.views = submit, req, nothing, lambda: [(form, "visitor", None)], lambda plain: [("visitor", None, page)]
    asyncio.run(st.store_and_look())
    assert [f.rule_id for f in st.out] == ["probe:stored:/c:body"]
