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
REDIRECT_PARAM = re.compile(r"(?i)^(url|next|redirect|redirect_uri|redirect_url|return|returnurl|return_to|goto|dest|destination|continue|target|to|redir|callback|forward|link)$")
SQL_ERR = re.compile(r"(?i)(You have an error in your SQL syntax|SQLSTATE\[|ORA-\d{5}|Unclosed quotation mark|PG::\w+Error|pg_query\(\)|sqlite3?\.OperationalError|SQLite3::|SQLITE_ERROR|SequelizeDatabaseError|SQLITE_\w+:|sequelize/lib/dialects|dialects/(sqlite|mysql|postgres)/query|sqlalchemy\.exc\.|psycopg2\.errors|org\.hibernate\.exception|java\.sql\.SQL\w*Exception|"
                     r"syntax error at or near|mysqli?_(query|fetch)|Microsoft OLE DB|ODBC SQL Server Driver|Incorrect syntax near|quoted string not properly terminated)")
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
            if base is None or base.status_code >= 500:
                continue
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
                tries = [(EXTERNAL, "")]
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
