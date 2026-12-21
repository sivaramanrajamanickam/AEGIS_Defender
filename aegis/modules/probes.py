"""Input-handling probes on parameters the crawler found (profile: advanced, needs operator approval).

GET requests only, one harmless value per parameter, no data is written. Findings are 'likely' - they show
the application mishandles input and need a human to confirm exploitability:

* reflected input returned un-encoded  -> possible reflected XSS
* a stray quote makes the page print a database error -> possible SQL injection (error-based)
* a redirect parameter accepts an external address     -> open redirect (confirmed: the Location header is observed)
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode

from ..models import Finding, Verification as V
from ..scope import ScopeError

CONF, LIKELY = V.CONFIRMED.value, V.LIKELY.value
REDIRECT_PARAM = re.compile(r"(?i)^(u|go|jump|out|back|ru|r_url|url|next|redirect|redirect_uri|redirect_url|return|returnurl|return_to|goto|dest|destination|continue|target|to|redir|callback|forward|link)$")
SQL_ERR = re.compile(r"(?i)(You have an error in your SQL syntax|SQLSTATE\[|ORA-\d{5}|Unclosed quotation mark|PG::\w+Error|pg_query\(\)|sqlite3?\.OperationalError|SQLite3::|SQLITE_ERROR|SequelizeDatabaseError|SQLITE_\w+:|sequelize/lib/dialects|dialects/(sqlite|mysql|postgres)/query|sqlalchemy\.exc\.|psycopg2\.errors|org\.hibernate\.exception|java\.sql\.SQL\w*Exception|"
                     r"unrecognized token|incomplete input|(database|sql|query) error.{0,120}(syntax|near|unterminated|unclosed)|near \"[^\"]{0,40}\": syntax error|syntax error at or near|mysqli?_(query|fetch)|Microsoft OLE DB|ODBC SQL Server Driver|Incorrect syntax near|quoted string not properly terminated)")
EXTERNAL = "https://aegis-redirect-test.invalid/x"       # .invalid can never resolve, so nothing external is ever contacted


def _with(url: str, name: str, value: str) -> str:
    p = urlparse(url)
    q = [(k, value if k == name else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
    if name not in [k for k, _ in q]:
        q.append((name, value))
    return urlunparse((p.scheme, p.netloc, p.path, "", urlencode(q), ""))


def targets(res, cap=40):
    """(url-with-query, param) pairs from crawled URLs and GET forms."""
    out, seen = [], set()
    for u in res.pages:
        p = urlparse(u)
        for k, _ in parse_qsl(p.query, keep_blank_values=True):
            key = (p.path, k)
            if key not in seen:
                seen.add(key)
                out.append((u, k))
    for u in sorted(getattr(res, "api_urls", ())):                # GET API calls the page's JavaScript made (e.g. /rest/products/search?q=)
        p = urlparse(u)
        for k, _ in parse_qsl(p.query, keep_blank_values=True):
            if p.path.startswith("/socket.io"):
                continue
            key = (p.path, k)
            if key not in seen:
                seen.add(key)
                out.append((u, k))
    for base, names in res.params.items():
        fd = getattr(res, "form_defaults", {}).get(base)
        full = base + "?" + urlencode(fd) if fd else base          # a GET form is sent whole (its button too): many pages only run their query when the button field is present
        for k in names:
            key = (urlparse(base).path, k)
            if key not in seen:
                seen.add(key)
                out.append((full, k))
    return out[:cap]


FILE_PARAM = re.compile(r"(?i)(file|page|path|include|template|doc|document|folder|dir|load|read|view|inc|lang|module|name)")
URL_PARAM = re.compile(r"(?i)(^|_)(url|uri|link|src|source|target|dest|site|feed|image|img|fetch|callback|host|domain)($|_)")
PASSWD = re.compile(r"root:[x*!]?:0:0:")
WININI = re.compile(r"(?i)\[(fonts|extensions|mci extensions)\]")
TRAVERSALS = ["../../../../../../../../etc/passwd", "....//....//....//....//....//....//....//....//etc/passwd", "/etc/passwd", "../../../../../../../../windows/win.ini"]


class _Listener:
    """Loopback-only listener used to prove a server-side request (SSRF) against a target that runs on this same machine."""
    def __init__(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        self.hits: list[str] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"aegis")

            def log_message(self, *a):
                pass
        self.srv = HTTPServer(("0.0.0.0", 0), H)   # nosec B104 - needed so a target inside a container can call back; only used while testing a loopback target, answers a fixed word to a random token path
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    @staticmethod
    def addresses() -> list[str]:
        """Addresses a target may reach us on: itself (127.0.0.1), the primary LAN address, and the usual Docker bridge gateway (the target may run in a container)."""
        import socket
        out = ["127.0.0.1"]
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
                so.connect(("192.0.2.1", 9))                  # no packet is sent; this only selects the outgoing interface
                out.append(so.getsockname()[0])
        except OSError:
            pass
        out.append("172.17.0.1")
        return list(dict.fromkeys(out))

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


async def run(aud, client, res, label="anonymous", cap=40) -> list[Finding]:
    out: list[Finding] = []
    local = aud.host in ("127.0.0.1", "localhost", "::1")
    lst = _Listener() if local else None
    try:
        return await _run(aud, client, res, label, cap, out, lst)
    finally:
        if lst:
            lst.close()


async def _run(aud, client, res, label, cap, out, lst) -> list[Finding]:
    for url, name in targets(res, cap):
        canary = "aegis" + secrets.token_hex(3)
        try:
            base = await aud.get(url, client=client)
            if base is None:
                continue                      # a 5xx baseline is kept: many endpoints answer 500 to a dummy value, and the probes compare against that text
            base_txt = base.text[:300_000]
            probe = canary + '"\'<' + canary[-3:] + ">"
            r = await aud.get(_with(url, name, probe), client=client)
            if r is not None and "html" in r.headers.get("content-type", "") and probe in r.text[:600_000]:
                out.append(Finding(title=f"Input '{name}' is reflected without encoding (possible XSS)", category="injection", severity="medium", asset=aud.host, source="aegis-probe",
                                   url=url.split("?")[0], rule_id=f"probe:reflect:{urlparse(url).path}:{name}", confidence="medium", verification=LIKELY, cwe=["CWE-79"],
                                   evidence=f"Sent a harmless marker containing quote and angle-bracket characters in '{name}' ({label} session); the response contained it unchanged.",
                                   impact="If the reflected context allows script, an attacker can run JavaScript in a victim's browser (session theft, actions as the user).",
                                   remediation="Encode output for its context (HTML-escape), use a template engine with auto-escaping, add a strict CSP."))
            r = await aud.get(_with(url, name, "1'"), client=client)
            if r is not None:
                m = SQL_ERR.search(r.text[:300_000])
                if m and not SQL_ERR.search(base_txt):
                    out.append(Finding(title=f"Parameter '{name}' triggers a database error (possible SQL injection)", category="injection", severity="high", asset=aud.host, source="aegis-probe",
                                       url=url.split("?")[0], rule_id=f"probe:sqli:{urlparse(url).path}:{name}", confidence="medium", verification=LIKELY, cwe=["CWE-89"],
                                       evidence=f"Appending a single quote to '{name}' made the page print a database error ({m.group(0)[:60]}). The unmodified request did not.",
                                       impact="An attacker may read or change the database.",
                                       remediation="Use parameterised queries / prepared statements for every database call; never build SQL by string concatenation. Hide database errors from users."))
            if FILE_PARAM.search(name):
                for val in TRAVERSALS:
                    r = await aud.get(_with(url, name, val), client=client)
                    if r is not None and (PASSWD.search(r.text[:300_000]) or WININI.search(r.text[:300_000])) and not PASSWD.search(base_txt):
                        out.append(Finding(title=f"Parameter '{name}' reads files outside its folder (path traversal / file inclusion)", category="injection", severity="high", asset=aud.host, source="aegis-probe",
                                           url=url.split("?")[0], rule_id=f"probe:traversal:{urlparse(url).path}:{name}", confidence="high", verification=CONF, cwe=["CWE-22"],
                                           evidence=f"Sending '{val}' in '{name}' made the page return the content of a system file (a harmless, world-readable one). Only the fact is stored, not the content.",
                                           impact="Attackers can read configuration files, source code and secrets on the server, and may reach code execution.",
                                           remediation="Never use a request value as a file name. Map allowed values to files with a fixed list, reject '..' and absolute paths, and run the app with minimal file permissions."))
                        break
            if not re.fullmatch(r"(?i)(submit|login|btn|button|action|token|user_token)", name):
                tag = "AEGIS" + secrets.token_hex(2)
                orig_v = dict(parse_qsl(urlparse(url).query, keep_blank_values=True)).get(name, "1")
                for sep in (";", "|", "&&"):
                    r = await aud.get(_with(url, name, f"{orig_v}{sep}echo {tag}$((6*7))"), client=client)
                    if r is not None and f"{tag}42" in r.text[:300_000]:
                        out.append(Finding(title=f"Parameter '{name}' runs operating-system commands (command injection)", category="injection", severity="critical", asset=aud.host, source="aegis-probe",
                                           url=url.split("?")[0], rule_id=f"probe:cmdi:{urlparse(url).path}:{name}", confidence="high", verification=CONF, cwe=["CWE-78"],
                                           evidence=f"Adding '{sep}echo <marker>$((6*7))' to '{name}' made the page print the marker followed by 42, which only a shell computes. Nothing else was run.",
                                           impact="An attacker can run any command on the server: full takeover.",
                                           remediation="Never pass request values to a shell. Use the language's library functions or an argument list without a shell, and validate the value against a strict allow-list."))
                        break
            if not re.fullmatch(r"(?i)(submit|login|btn|button|action|token|user_token)", name):
                m1, m2 = secrets.token_hex(2), secrets.token_hex(2)
                for syn, pre in (("{{3*13}}", "tpl"), ("${3*13}", "tpl"), ("<%= 3*13 %>", "tpl"), ("{{'7'*3}}", "rep")):
                    r = await aud.get(_with(url, name, f"{m1}{syn}{m2}"), client=client)
                    want = f"{m1}39{m2}" if pre == "tpl" else f"{m1}777{m2}"
                    if r is not None and want in r.text[:300_000]:
                        out.append(Finding(title=f"Parameter '{name}' is evaluated by a template engine (server-side template injection)", category="injection", severity="critical", asset=aud.host, source="aegis-probe",
                                           url=url.split("?")[0], rule_id=f"probe:ssti:{urlparse(url).path}:{name}", confidence="high", verification=CONF, cwe=["CWE-1336", "CWE-94"],
                                           evidence=f"Sending '{syn}' (arithmetic only) in '{name}' made the page print the computed result between two markers. Nothing else was run.",
                                           impact="Template injection normally leads to running any code on the server.",
                                           remediation="Never build a template from request text. Pass values to a fixed template as data, and use a sandboxed engine if users must write templates."))
                        break
                k1, k2 = 7, 191
                r0 = await aud.get(_with(url, name, "7"), client=client)
                r = await aud.get(_with(url, name, f"{k1}*{k2}"), client=client)
                if r is not None and str(k1 * k2) in r.text[:300_000] and not (r0 is not None and str(k1 * k2) in r0.text[:300_000]):
                    out.append(Finding(title=f"Parameter '{name}' is evaluated as code (code injection)", category="injection", severity="critical", asset=aud.host, source="aegis-probe",
                                       url=url.split("?")[0], rule_id=f"probe:codeinj:{urlparse(url).path}:{name}", confidence="medium", verification=LIKELY, cwe=["CWE-94"],
                                       evidence=f"Sending the arithmetic '{k1}*{k2}' in '{name}' returned {k1 * k2}, which means the server computed it. Nothing else was run.",
                                       impact="An attacker can usually run any code on the server.",
                                       remediation="Never evaluate request text (eval/exec/compile). Parse the value with a strict parser or a fixed list of operations."))
            if lst and URL_PARAM.search(name):
                tok = "aegis-" + secrets.token_hex(4)
                for addr in lst.addresses():
                    su = _with(url, name, f"http://{addr}:{lst.port}/{tok}")
                    aud.g.check_url(su.split("?")[0])
                    await aud.g.throttle()
                    was = client.follow_redirects
                    client.follow_redirects = False                  # a redirect to our address is an open redirect, not SSRF: only the SERVER itself may reach the listener
                    try:
                        await client.get(su, follow_redirects=False)
                    except Exception:
                        pass
                    client.follow_redirects = was
                    if any(tok in h for h in lst.hits):
                        break
                if any(tok in h for h in lst.hits):
                    out.append(Finding(title=f"Parameter '{name}' makes the server fetch any address (SSRF)", category="injection", severity="high", asset=aud.host, source="aegis-probe",
                                       url=url.split("?")[0], rule_id=f"ssrf:probe:{urlparse(url).path}:{name}", confidence="high", verification=CONF, cwe=["CWE-918"],
                                       evidence=f"AEGIS' own listener on this machine received a request caused by '{name}' (token matched).",
                                       impact="Attackers can make your server call internal services, cloud metadata addresses and other hosts that are hidden from the internet.",
                                       remediation="Fetch only addresses from a fixed allow-list, resolve the host first and refuse private/loopback/link-local ranges, disable redirects, and place the fetcher in a network zone without access to internal systems."))
            if REDIRECT_PARAM.match(name):
                client.follow_redirects = False
                aud.g.check_url(_with(url, name, EXTERNAL).split("?")[0])
                await aud.g.throttle()
                orig = dict(parse_qsl(urlparse(url).query)).get(name, "")
                tries = [(EXTERNAL, ""), ("//aegis-redirect-test.invalid/x", " (protocol-relative form: the check only rejects http:// and https://)")]
                if orig.startswith(("http://", "https://")):          # the app allow-lists some address: test the classic substring bypasses with that very address
                    tries += [(f"https://aegis-redirect-test.invalid/?{orig}", " (bypasses the allow-list: the check only looks for an approved address anywhere in the text)"),
                              (f"https://aegis-redirect-test.invalid/#{orig}", " (bypasses the allow-list via the fragment)")]
                rr, loc, how = None, "", ""
                for val, how in tries:
                    aud.g.check_url(_with(url, name, val).split("?")[0])
                    await aud.g.throttle()
                    rr = await client.get(_with(url, name, val), follow_redirects=False)
                    loc = rr.headers.get("location", "")
                    if rr.is_redirect and urlparse(loc).hostname == "aegis-redirect-test.invalid":
                        break
                if rr is not None and rr.is_redirect and urlparse(loc).hostname == "aegis-redirect-test.invalid":
                    out.append(Finding(title=f"Open redirect via parameter '{name}'", category="injection", severity="medium", asset=aud.host, source="aegis-probe",
                                       url=url.split("?")[0], rule_id=f"probe:redirect:{urlparse(url).path}:{name}", confidence="high", verification=CONF, cwe=["CWE-601"],
                                       evidence=f"{rr.status_code} Location: {loc}{how}", impact="Attackers can send victims a trusted-looking link that lands on a phishing site.",
                                       remediation="Only redirect to relative paths or to an allow-list of known hosts."))
        except ScopeError:
            continue
        except Exception:      # one broken URL must not stop the rest; absence of results is reported via the check's own status
            continue
    return out


async def run_forms(aud, client, res, label="anonymous", cap=14) -> tuple[list[Finding], int]:
    """POST forms: the same harmless markers (quote, echo arithmetic, reflection) sent in each text field.
    POST is a state-changing method, so this only runs when the operator approved write tests (disposable test data) - see AuthConfig.write_approved."""
    out: list[Finding] = []
    cfg = getattr(aud, "auth_cfg", None)
    if not (cfg and getattr(cfg, "write_approved", False)):
        return out, 0
    aud.g.require_profile("advanced")
    from . import crawler
    from urllib.parse import urljoin
    n = 0
    seen = set()
    for f in res.forms:
        if f["method"] != "post" or any(x["type"] in ("password", "file") for x in f["inputs"]):
            continue
        key = f["action_url"].split("?")[0]
        fields = [x for x in f["inputs"] if x["type"] in ("text", "search", "textarea", "input", "") and x["name"]]
        if key in seen or not fields or n >= cap:
            continue
        seen.add(key)
        n += 1
        page = f.get("page") or key
        for fld in fields:
            try:
                async def send(value):
                    pg = await aud.get(page, client=client)           # fresh hidden fields (anti-forgery tokens) for every request
                    form = f
                    if pg is not None and "html" in pg.headers.get("content-type", ""):
                        for f2 in crawler.parse_html(pg.text[:600_000]).forms:
                            if f2["method"] == "post" and urljoin(page, f2["action"] or page).split("?")[0] == urljoin(page, f["action"] or page).split("?")[0]:
                                form = dict(f2, action_url=f["action_url"])
                                break
                    data = {}
                    for x in form["inputs"]:
                        if not x["name"] or x["type"] in ("checkbox", "radio", "file", "reset", "image"):
                            continue
                        if x["type"] in ("submit", "button"):
                            if x.get("value"):
                                data.setdefault(x["name"], x["value"])
                            continue
                        data[x["name"]] = x.get("value") or "1"
                    data[fld["name"]] = value
                    return await aud.get(f["action_url"], method="POST", client=client, data=data)
                tag = "AEGIS" + secrets.token_hex(2)
                for sep in (";", "|", "&&"):
                    r = await send(f"1{sep}echo {tag}$((6*7))")
                    if r is not None and f"{tag}42" in r.text[:300_000]:
                        out.append(Finding(title=f"Form field '{fld['name']}' runs operating-system commands (command injection)", category="injection", severity="critical", asset=aud.host, source="aegis-probe",
                                           url=key, rule_id=f"probe:cmdi:{urlparse(key).path}:{fld['name']}", confidence="high", verification=CONF, cwe=["CWE-78"],
                                           evidence=f"Sending '{sep}echo <marker>$((6*7))' in '{fld['name']}' (POST, {label} session) made the page print the marker followed by 42.",
                                           impact="An attacker can run any command on the server.", remediation="Never pass form values to a shell; use library functions or an argument list and a strict allow-list."))
                        break
                base_r = await send("1")
                r = await send("1'")
                if r is not None and SQL_ERR.search(r.text[:300_000]) and not (base_r is not None and SQL_ERR.search(base_r.text[:300_000])):
                    out.append(Finding(title=f"Form field '{fld['name']}' triggers a database error (possible SQL injection)", category="injection", severity="high", asset=aud.host, source="aegis-probe",
                                       url=key, rule_id=f"probe:sqli:{urlparse(key).path}:{fld['name']}", confidence="medium", verification=LIKELY, cwe=["CWE-89"],
                                       evidence=f"A single quote in '{fld['name']}' (POST, {label} session) made the page print a database error.", impact="An attacker may read or change the database.",
                                       remediation="Use parameterised queries / prepared statements; hide database errors from users."))
                canary = "aegis" + secrets.token_hex(3)
                probe = canary + '"\'<' + canary[-3:] + ">"
                r = await send(probe)
                if r is not None and "html" in r.headers.get("content-type", "") and probe in r.text[:600_000]:
                    out.append(Finding(title=f"Form field '{fld['name']}' is reflected without encoding (possible XSS)", category="injection", severity="medium", asset=aud.host, source="aegis-probe",
                                       url=key, rule_id=f"probe:reflect:{urlparse(key).path}:{fld['name']}", confidence="medium", verification=LIKELY, cwe=["CWE-79"],
                                       evidence=f"A marker with quote and angle-bracket characters sent in '{fld['name']}' (POST, {label} session) came back unchanged.",
                                       impact="If the context allows script, an attacker can run JavaScript in a victim's browser.", remediation="HTML-encode output for its context; use auto-escaping templates; add a strict CSP."))
            except ScopeError:
                continue
            except Exception:
                continue
    return out, n


async def run_posts(aud, client, res, label="anonymous", cap=14) -> tuple[list[Finding], int]:
    """POST endpoints given by the operator (API description) or found as forms: XML body (entity processing / XXE) and JSON body (quote -> database error,
    echo arithmetic). POST changes state, so only with approved write tests. Nothing is stored or executed beyond the harmless markers."""
    out: list[Finding] = []
    cfg = getattr(aud, "auth_cfg", None)
    if not (cfg and getattr(cfg, "write_approved", False)):
        return out, 0
    aud.g.require_profile("advanced")
    n = 0
    seen = set()
    tgt = [(u, []) for u in sorted(getattr(res, "post_endpoints", ()))]
    tgt += [(f["action_url"], [x["name"] for x in f["inputs"] if x["name"] and x["type"] in ("text", "search", "textarea", "input", "")]) for f in res.forms if f["method"] == "post" and f.get("id") == "seed"]
    for url, fields in tgt:
        key = url.split("?")[0]
        if key in seen or n >= cap:
            continue
        seen.add(key)
        n += 1
        try:
            tag = "AEGIS" + secrets.token_hex(3)
            ent = f'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "{tag}">]><r><a>&x;</a><name>&x;</name></r>'
            r = await aud.get(key, method="POST", client=client, content=ent, headers={"Content-Type": "application/xml"})
            if r is not None and tag in r.text[:300_000] and f"&x;" not in r.text[:300_000]:
                ev = f"An XML body with a harmless internal entity was accepted and the entity was expanded in the answer ({label} session)."
                conf, ver = "medium", LIKELY
                rf = await aud.get(key, method="POST", client=client, content='<?xml version="1.0"?><!DOCTYPE r [<!ENTITY y SYSTEM "file:///etc/passwd">]><r><a>&y;</a><name>&y;</name></r>', headers={"Content-Type": "application/xml"})
                if rf is not None and PASSWD.search(rf.text[:300_000]):
                    ev += " A second request with an external file entity made the page return a world-readable system file (only the fact is stored)."
                    conf, ver = "high", CONF
                out.append(Finding(title="The XML parser expands entities from the request (XXE)", category="injection", severity="high", asset=aud.host, source="aegis-probe",
                                   url=key, rule_id=f"probe:xxe:{urlparse(key).path}", confidence=conf, verification=ver, cwe=["CWE-611"], evidence=ev,
                                   impact="Attackers can make the server read local files, call internal addresses or exhaust memory (entity expansion).",
                                   remediation="Disable DTDs and external entities in the XML parser (e.g. defusedxml in Python, FEATURE_SECURE_PROCESSING in Java), or switch to JSON."))
            # multipart XML upload: fields come from the endpoint's own GET page (a file input), never guessed
            try:
                from . import crawler as _cr
                pg = await aud.get(key, client=client)
                if pg is not None and "html" in pg.headers.get("content-type", ""):
                    for f2 in _cr.parse_html(pg.text[:300_000]).forms:
                        for fi in [x for x in f2["inputs"] if x["type"] == "file" and x["name"]]:
                            t3 = "AEGIS" + secrets.token_hex(3)
                            doc = f'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "{t3}">]><r><a>&x;</a><name>&x;</name></r>'
                            r = await aud.get(key, method="POST", client=client, files={fi["name"]: ("a.xml", doc.encode(), "application/xml")})
                            if r is not None and t3 in r.text[:300_000] and "&x;" not in r.text[:300_000]:
                                out.append(Finding(title="The XML parser expands entities from an uploaded file (XXE)", category="injection", severity="high", asset=aud.host, source="aegis-probe",
                                                   url=key, rule_id=f"probe:xxe:{urlparse(key).path}", confidence="medium", verification=LIKELY, cwe=["CWE-611"],
                                                   evidence=f"An uploaded XML file with a harmless internal entity was parsed and the entity expanded in the answer ({label} session).",
                                                   impact="Attackers can make the server read local files, call internal addresses or exhaust memory.",
                                                   remediation="Disable DTDs and external entities in the XML parser (defusedxml / FEATURE_SECURE_PROCESSING)."))
            except ScopeError:
                raise
            except Exception:
                pass
            # login bypass: a wrong-password baseline versus injection payloads (SQL quote logic and NoSQL operators), only on endpoints that look like a sign-in
            if re.search(r"(?i)login|signin|auth|session", key):
                uk = next((f for f in fields if re.search(r"(?i)user|name|email|login", f)), None)
                pk = next((f for f in fields if re.search(r"(?i)pass|pwd", f)), None) or ("password" if uk else None)
                if uk and pk:
                    async def attempt(u, pw, js):
                        kw = {"json": {uk: u, pk: pw}} if js else {"data": {uk: u, pk: pw}}
                        aud.g.check_url(key)
                        await aud.g.throttle()
                        try:
                            return await client.post(key, follow_redirects=False, **kw)      # no redirect following: the redirect itself is the evidence
                        except Exception:
                            return None
                    for js in (False, True):
                        b = await attempt("aegis-nobody", "aegis-wrong", js)
                        if b is None:
                            continue
                        cands = [("' OR '1'='1' -- ", "x", "an always-true SQL condition"), ("admin' -- ", "x", "a SQL comment that drops the password check")]
                        if js:
                            cands += [({"$ne": None}, {"$ne": None}, "NoSQL 'not equal' operators instead of text")]
                        for u, pw, why in cands:
                            r = await attempt(u, pw, js)
                            if r is None:
                                continue
                            loc = r.headers.get("location", "")
                            ok_status = r.status_code < 400 and b.status_code >= 400
                            ok_redirect = r.is_redirect and (not b.is_redirect or loc != b.headers.get("location", "")) and not re.search(r"(?i)login|signin|error", loc)
                            ok_cookie = bool(r.headers.get("set-cookie")) and not b.headers.get("set-cookie") and r.status_code < 400
                            if ok_status or ok_redirect or ok_cookie:
                                nosql = isinstance(u, dict)
                                out.append(Finding(title="Sign-in can be bypassed with an injection payload" + (" (NoSQL operators)" if nosql else " (SQL)"), category="injection", severity="critical", asset=aud.host, source="aegis-probe",
                                                   url=key, rule_id=f"probe:{'nosqli' if nosql else 'sqli-login'}:{urlparse(key).path}", confidence="high", verification=CONF, cwe=["CWE-943" if nosql else "CWE-89"],
                                                   evidence=f"A wrong password gave HTTP {b.status_code}; a request with {why} gave HTTP {r.status_code}{' to ' + loc if loc else ''}. No real account name or password was used.",
                                                   impact="Anyone can sign in as any user, including administrators, without a password.",
                                                   remediation="Use parameterised queries and compare password hashes in code; reject non-string credentials (type-check JSON) and never pass request objects straight into a database query."))
                                break
            for fld in fields:
                async def sj(v):
                    return await aud.get(key, method="POST", client=client, json={f: (v if f == fld else "1") for f in fields})
                b = await sj("1")
                r = await sj("1'")
                if r is not None and SQL_ERR.search(r.text[:300_000]) and not (b is not None and SQL_ERR.search(b.text[:300_000])):
                    out.append(Finding(title=f"JSON field '{fld}' triggers a database error (possible SQL injection)", category="injection", severity="high", asset=aud.host, source="aegis-probe",
                                       url=key, rule_id=f"probe:sqli:{urlparse(key).path}:{fld}", confidence="medium", verification=LIKELY, cwe=["CWE-89"],
                                       evidence=f"A single quote in the JSON field '{fld}' ({label} session) made the page print a database error.", impact="An attacker may read or change the database.",
                                       remediation="Use parameterised queries / prepared statements; hide database errors from users."))
                t2 = "AEGIS" + secrets.token_hex(2)
                for sep in (";", "|", "&&"):
                    r = await sj(f"1{sep}echo {t2}$((6*7))")
                    if r is not None and f"{t2}42" in r.text[:300_000]:
                        out.append(Finding(title=f"JSON field '{fld}' runs operating-system commands (command injection)", category="injection", severity="critical", asset=aud.host, source="aegis-probe",
                                           url=key, rule_id=f"probe:cmdi:{urlparse(key).path}:{fld}", confidence="high", verification=CONF, cwe=["CWE-78"],
                                           evidence=f"Sending '{sep}echo <marker>$((6*7))' in the JSON field '{fld}' made the page print the marker followed by 42.",
                                           impact="An attacker can run any command on the server.", remediation="Never pass request values to a shell; use library functions or an argument list and a strict allow-list."))
                        break
        except ScopeError:
            continue
        except Exception:
            continue
    return out, n


async def path_probes(aud, client, res, label="anonymous", cap=15) -> list[Finding]:
    """Path parameters from a public API description (/users/v1/{name}): a stray quote that makes the API print a database error."""
    out = []
    for tpl in sorted(t for t in getattr(res, "path_templates", ()) if t.count("{}") == 1)[:cap]:
        try:
            base = await aud.get(tpl.replace("{}", "aegis" + secrets.token_hex(2)), client=client)
            r = await aud.get(tpl.replace("{}", "aegis'"), client=client)
            if r is not None and SQL_ERR.search(r.text[:300_000]) and not (base is not None and SQL_ERR.search(base.text[:300_000])):
                path = urlparse(tpl).path
                out.append(Finding(title=f"Path parameter in {path} triggers a database error (possible SQL injection)", category="injection", severity="high", asset=aud.host, source="aegis-probe",
                                   url=tpl.replace("{}", "x"), rule_id=f"probe:sqli:{path}:path", confidence="medium", verification=LIKELY, cwe=["CWE-89"],
                                   evidence=f"A single quote in the URL path segment made the API print a database error ({label} session). A normal value did not.",
                                   impact="An attacker may read or change the database.", remediation="Use parameterised queries / prepared statements; never build SQL from path or query values; hide database errors."))
        except ScopeError:
            continue
        except Exception:
            continue
    return out
