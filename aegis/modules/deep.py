"""Every input in every mode: the second look at each address, form and JSON body the scan knows.

The first round of injection tests sends one value to one input and leaves everything else as it was. That misses flaws that only show when
  * another field has a certain word        (render_mode=template, format=custom, action=test_webhook)
  * the right person asks                  (an address that only answers to a signed-in or an administrator account)
  * the text has a certain form            (XML with the elements the program reads, an address with another spelling, '../' written differently)
  * the answer appears somewhere else      (the list page, the feed, AEGIS' own listener)

So each address is first opened as every identity to learn who may use it, then every input is tested once per word that the other fields offer.
Same rules as the other writing tests: only with the write approval and a target marked as disposable; values are arithmetic, markers, a world-readable system file or an
address that AEGIS listens on itself. Nothing is deleted, no command is run."""
from __future__ import annotations

import html
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlparse

from ..scope import ScopeError
from . import apiexpo, auth, crawler
from .probes import EXTERNAL, PASSWD, SQL_ERR, _Listener
from .stateful import CONF, LIKELY, SKIP_FIELD, TEXTY, Stateful, _name_of, privileged

BUDGET, SECONDS, MAX_ADDRESSES = 3600, 540, 70
NO_WORD = re.compile(r"(?i)delete|remove|destroy|reset|drop|wipe|purge|truncate|logout|clear|uninstall|shutdown|ban|disable")
URLISH = re.compile(r"(?i)(^|_|-)(url|uri|link|src|source|dest|site|feed|image|img|fetch|callback|host|domain|webhook|endpoint|proxy|avatar|logo|remote)s?\d*($|_|-)|(url|uri)\d*$")
GOISH = re.compile(r"(?i)^(u|go|jump|out|back|ru|r_url|url|uri|next|redirect\w*|return\w*|goto|dest|destination|continue|target|to|redir|callback|forward|link|ref|referer|referrer)$")
FILEISH = re.compile(r"(?i)file|path|page|include|template|doc|folder|dir|load|read|view|inc|lang|module|name|log|report|attachment|media|poster|img|image|download")
TEMPLATEISH = re.compile(r"(?i)template|content|message|msg|body|text|html|subject|desc|title|custom|format|layout|offer|announce|note|bio|about|comment|synopsis|greeting|signature|footer|header|name|email")
XMLISH = re.compile(r"(?i)xml|rss|feed|import|payload|document|opml|soap|svg|data|upload")
SORTISH = re.compile(r"(?i)sort|order|by|dir|column|filter|field|status|category|id$")
BUTTON = re.compile(r"(?i)^(submit|login|btn|button|csrf\w*|token|user_token|_token)$")
HOST = "aegis-redirect-test.invalid"
XML_FAIL = re.compile(r"(?i)failed to load|failure to process entity|i/o (warning|error)|xml (parse|syntax) error|not well-?formed|parser error|no such file|filenotfound|could not (open|load)|invalid xml|error (parsing|importing) xml")
NOT_KNOWN = re.compile(r"(?i)does ?n[o']t exist|not found|no such|unknown|not exist|invalid (name|title|product|item|user)")
SECRET = re.compile(r"""(?i)\b((?:flask_|app_|jwt_)?secret(?:_?key)?|api[_-]?key|db_?pass(?:word)?|mysql_\w*password|client_secret|aws_secret\w*|access_token|private_key)\b["']?(?:</t[dh]>\s*<td[^>]*>|\s*(?:=>|[:=])\s*)["']?([^\s"'<>,;]{6,})""")
JSON_SECRET = re.compile(r"""(?i)["'](password|passwd|pwd|secret\w*|\w*_secret|\w*token|\w*api_?key)["']\s*:\s*["']([^"']{4,})["']""")
PLACEHOLDER = re.compile(r"(?i)^(\*+|x+|your\w*|null|none|true|false|undefined|redacted|example|changeme|required|\W+)$|^[\[{<(]")
DUMP = re.compile(r"(?i)-- (MySQL|MariaDB) dump|PostgreSQL database dump|CREATE TABLE[\s\S]{1,20000}?INSERT INTO")
TRACE = re.compile(r"Traceback \(most recent call last\)|at [\w.$]+\([\w]+\.java:\d+\)|(?:Fatal|Parse) error</b>:|Whitelabel Error Page|Werkzeug Debugger")
LOOKUP = re.compile(r"(?i)^(q|query|term|search\w*|keyword|prefix|text|s|find|lookup|name|title)$")
SERVER_KEY = re.compile(r"(?i)api_?key|_secret|secret_?key|private_key|db_?pass|client_secret|smtp_pass")
SETUP = set("database db_host db_name db_user dbname host hostname port php_version python_version server server_software document_root debug env environment admin_email config upload_path base_dir root_path extensions redis_url database_url smtp_host mail_host loaded_modules".split())
SEARCH = re.compile(r"(?i)^(q|query|s|search|keyword|term|find|kw)$")
PRIVATE = re.compile(r"(?i)/(my-?)?(drafts?|private|unpublished|confidential|hidden|inbox|messages?|invoices?|payslips?|medical|grades?|results?|preferences|api-?keys?)(/|$|\.)")
LOGINISH = re.compile(r"(?i)/(log-?in|sign-?in|auth)([/._?]|$)")


class Ear:
    """AEGIS' own small web server on this machine: records who asks, and can hand out a document. Used only when the target runs on this same machine."""

    def __init__(self):
        self.hits: list[str] = []
        self.docs: dict[str, tuple[str, str]] = {}
        self.bodies: dict[str, str] = {}
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                key = self.path.strip("/").split("?")[0]
                outer.hits.append(key)
                kind, body = outer.docs.get(key, ("text/plain", "aegis " + key))
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.end_headers()
                self.wfile.write(body.encode())

            def do_POST(self):
                size = min(int(self.headers.get("Content-Length") or 0), 100_000)
                outer.bodies[self.path.strip("/").split("?")[0]] = self.rfile.read(size).decode("utf-8", "replace")
                self.do_GET()

            do_HEAD = do_GET

            def log_message(self, *a):
                pass
        self.srv = HTTPServer(("0.0.0.0", 0), H)   # nosec B104 - a target inside a container must be able to call back; loopback targets only, fixed answers, lives for the length of the test
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.good = ""

    def addresses(self) -> list[str]:
        """The address that worked before comes first."""
        a = _Listener.addresses()
        return sorted(a, key=lambda x: x != self.good)

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@dataclass
class Address:
    method: str
    url: str                                                       # a POST address keeps its query (?product=1): some forms only work with it
    fields: dict                                                   # name -> value that a person would send
    kinds: dict = field(default_factory=dict)                      # name -> input type
    options: dict = field(default_factory=dict)                    # name -> words that this field offers or that the program compares it with
    form: dict | None = None
    label: str = "anonymous"
    client: object = None
    base: object = None                                            # the ordinary answer
    raw: bool = False
    caller: str = ""                                               # the field whose address the server really opened

    @property
    def path(self):
        return urlparse(self.url).path

    @property
    def files(self):
        return [n for n, t in self.kinds.items() if t == "file"]


class Deep(Stateful):
    def __init__(self, aud, sources):
        super().__init__(aud, sources)
        self.t0 = time.monotonic()
        self.local = aud.host in ("127.0.0.1", "localhost", "::1")
        self.ear = Ear() if self.local else None
        self.known = {f.rule_id for f in aud.findings}
        self.token: dict = {}
        self.asked: list = []                                          # addresses that named the value they miss
        self.sent = 0

    # ---------------------------------------------------------------- plumbing
    async def req(self, client, url, method="GET", **kw):
        self.n += 1
        if self.n > BUDGET or time.monotonic() - self.t0 > SECONDS:
            raise ScopeError("budget reached")
        try:
            return await self.aud.get(url, method=method, client=client, **kw)
        except ScopeError:
            return None

    async def raw_req(self, client, url, method="GET", **kw):
        """One request without following the redirect: the redirect is the answer."""
        self.n += 1
        if self.n > BUDGET or time.monotonic() - self.t0 > SECONDS:
            raise ScopeError("budget reached")
        try:
            self.aud.g.check_url(url.split("?")[0])
        except ScopeError:
            return None
        await self.aud.g.throttle()
        try:
            return await client.request(method, url, follow_redirects=False, **kw)
        except Exception:  # noqa: BLE001 - no answer is an answer too
            return None

    def has(self, kind: str, path: str, name: str = "") -> bool:
        return any(r.startswith(f"{kind}:{path}") and (not name or r.endswith(":" + name)) for r in self.known | self.rules)

    def _priv(self, label):
        s = label.replace("logged in as ", "")
        return s in self.sessions and privileged(self.aud, s, _name_of(self.sessions, s))

    # ---------------------------------------------------------------- what is there, and who may use it
    def addresses(self) -> list[tuple[Address, list]]:
        """Each address once per method and set of names, with everybody who saw it."""
        found: dict = {}

        def put(key, a, who):
            if a.method == "GET" and any(crawler.SWITCH_NAME.match(n) for n in a.fields):
                return                                                # it turns something on or off for everybody
            e = found.setdefault(key, (a, []))
            if who not in e[1]:
                e[1].append(who)
            for n, o in a.options.items():
                e[0].options.setdefault(n, o)
            if len(a.fields) > len(e[0].fields):                    # the fuller version of the same form
                e[0].fields, e[0].kinds, e[0].form = a.fields, a.kinds, a.form
        for label, cl, res in self.sources:
            for u in list(res.pages) + sorted(res.api_urls):
                q = dict(parse_qsl(urlparse(u).query, keep_blank_values=True))
                if q and not crawler.UNSAFE_URL.search(u):
                    put(("GET", urlparse(u).path, tuple(sorted(q))), Address("GET", u.split("?")[0], q, options=dict(res.choices.get(u.split("?")[0], {}))), (label, cl))
            for b, names in res.params.items():
                if names and not crawler.UNSAFE_URL.search(b):
                    d = dict(res.form_defaults.get(b, []))
                    put(("GET", urlparse(b).path, ""), Address("GET", b, {**d, **{n: d.get(n, "1") for n in names}}, options=dict(res.choices.get(b, {}))), (label, cl))
            for f in res.forms:
                if f["method"] == "get":
                    base = f["action_url"].split("?")[0]
                    opts = {x["name"]: x["options"] for x in f["inputs"] if x.get("options") and x["name"]}
                    put(("GET", urlparse(base).path, ""), Address("GET", base, {x["name"]: x.get("value") or "1" for x in f["inputs"] if x["name"]}, options=opts), (label, cl))
                    continue
                if crawler.UNSAFE_URL.search(f["action_url"]) and not re.search(r"(?i)order|cart|checkout|(reset|change|forgot)[_-]?password|password[_-]?(reset|change)", f["action_url"]):
                    continue
                if any(x["type"] == "password" for x in f["inputs"]):
                    continue
                kinds = {x["name"]: x["type"] for x in f["inputs"] if x["name"]}
                if any(NO_WORD.search(x.get("value") or "") for x in f["inputs"] if x["name"] in ("action", "op", "do")):
                    continue
                opts = {x["name"]: x["options"] for x in f["inputs"] if x.get("options") and x["name"]}
                b = f["action_url"].split("?")[0]
                src = f.get("id") == "seed"
                vals = {x["name"]: x.get("value") or "" for x in f["inputs"] if x["name"] and x["type"] not in ("file", "reset", "image")}
                put(("POST", urlparse(b).path, "" if src else tuple(sorted(kinds))), Address("POST", f["action_url"], vals, kinds, opts, f), (label, cl))
            for u in sorted(res.post_endpoints):
                put(("RAW", urlparse(u).path, ""), Address("POST", u, {}, raw=True), (label, cl))
        out = []
        for (m, p, names), (a, who) in found.items():
            if m == "GET" and names and ("GET", p, "") in found and set(names) <= set(found[("GET", p, "")][0].fields):
                full = found[("GET", p, "")][0]
                full.fields.update({k: v for k, v in a.fields.items() if v and full.fields.get(k) in ("", "1")})      # a value that the site itself used
                continue
            out.append((a, who))
        interesting = lambda a: (any(URLISH.search(n) or FILEISH.search(n) or XMLISH.search(n) or GOISH.match(n) for n in a.fields) or a.raw or bool(a.files), bool(a.options))      # noqa: E731
        out.sort(key=lambda t: interesting(t[0]), reverse=True)
        return out[:MAX_ADDRESSES]

    @staticmethod
    def refused(r) -> bool:
        if r is None or r.status_code in (401, 403, 404, 405, 407):
            return True
        return bool(LOGINISH.search(str(r.url))) or (r.is_redirect and bool(LOGINISH.search(r.headers.get("location", ""))))

    async def settle(self, a: Address, who: list) -> None:
        """Pick the identity with the fewest rights that gets a real answer."""
        order = sorted(who, key=lambda w: (self._priv(w[0]), w[0] == "anonymous"))
        for label, cl in order:
            a.label, a.client = label, cl
            r = await self.send(a, {})
            if not self.refused(r):
                a.base = r
                return
        a.label, a.client = order[-1] if self._priv(order[-1][0]) else order[0]
        a.base = None

    async def tokens(self, a: Address) -> dict:
        """Current hidden values (anti-forgery token) for this form, or for this session when the form itself has no page."""
        need = [n for n in a.fields if SKIP_FIELD.search(n)]
        if not need:
            return {}
        pages = [a.form["page"]] if a.form and a.form.get("page") and a.form.get("id") != "seed" else []
        res = next(r for lb, _, r in self.sources if lb == a.label)
        pages += [f["page"] for f in res.forms if f.get("page") and set(need) & {x["name"] for x in f["inputs"] if x.get("value")} and f.get("id") != "seed"][:2]
        for pg in dict.fromkeys(pages):
            r = await self.req(a.client, pg)
            if r is None:
                continue
            got = {x["name"]: x["value"] for f in crawler.parse_html(r.text[:600_000]).forms for x in f["inputs"] if x["name"] in need and x.get("value")}
            if got:
                return got
        return {}

    def filled(self, a: Address, values: dict) -> dict:
        out = {}
        for n, v in a.fields.items():
            t = a.kinds.get(n, "text")
            if t == "file":
                continue
            if v:
                out[n] = v
            elif a.options.get(n):
                out[n] = a.options[n][0]
            elif t == "email" or re.search(r"(?i)mail", n):
                out[n] = "aegis@bench.test"
            elif URLISH.search(n):
                out[n] = self.aud.base + "/"
            else:
                out[n] = "1"
        out.update(values)
        return out

    async def send(self, a: Address, values: dict, follow=True, files=None):
        self.sent += 1
        go = self.req if follow else self.raw_req
        if a.method == "GET":
            return await go(a.client, a.url.split("?")[0] + "?" + urlencode(self.filled(a, values)))
        data = self.filled(a, {**(await self.tokens(a)), **values})
        kw = {"files": files} if files else {}
        r = await go(a.client, a.url, "POST", data=data, **kw)
        if r is not None and r.status_code in (400, 415, 422) and not files and (a.raw or (a.form or {}).get("id") == "seed"):
            j = await go(a.client, a.url, "POST", json=data)
            if j is not None and j.status_code != r.status_code:
                return j
        return r

    def modes(self, a: Address, name: str) -> list[dict]:
        """The ordinary request, then one per word of the other fields. A word that names a removal is never sent."""
        out = [{}]
        for n, words in a.options.items():
            if n != name:
                out += [{n: w} for w in words if w and w != a.fields.get(n) and not NO_WORD.search(w)][:6]
        return out[:9]

    # ---------------------------------------------------------------- the tests
    async def ssrf(self, a: Address, name: str):
        if not self.ear:
            return
        known = self.has("ssrf:probe", a.path, name)                 # found by an earlier step: only the questions that follow from it are open
        if known and self.has("probe:xxe", a.path, name):
            return
        for mode in self.modes(a, name) + await self.existing(a, name):
            for addr in self.ear.addresses():
                tok = "aegis-" + secrets.token_hex(4)
                r = await self.send(a, {**mode, name: f"http://{addr}:{self.ear.port}/{tok}"}, follow=False)
                if tok not in self.ear.hits:
                    continue
                self.ear.good, a.caller = addr, name
                if known:
                    await self.fetched_xml(a, name, mode, addr)
                    return
                shown = r is not None and f"aegis {tok}" in r.text[:400_000]
                self.add(f"ssrf:probe:{a.path}:{name}", f"'{name}' makes the server fetch any address (SSRF)", "high", a.url,
                         f"AEGIS' own listener on this machine received a request caused by '{name}' ({a.label}{self.said(mode)}). " + ("The page also showed the fetched text." if shown else "The page did not show the fetched text."),
                         "Attackers can make your server call internal services, cloud metadata addresses and other hosts that are hidden from the internet.",
                         "Fetch only addresses from a fixed allow-list, resolve the host first and refuse private, loopback and link-local ranges, and do not follow redirects.", ["CWE-918"], CONF, "high")
                await self.fetched_xml(a, name, mode, addr)
                return
        if not known:
            await self.own_address(a, name)

    async def ssrf_as_anyone(self, a: Address, name: str, who: list):
        """A form can be shown to everybody and work only for some (the owner of a group, say): other accounts get a try too."""
        first = (a.label, a.client)
        await self.ssrf(a, name)
        for label, cl in [w for w in who if w[0] != first[0] and w[0] != "anonymous"][:3] if a.method == "POST" else []:
            if self.has("ssrf:probe", a.path, name):
                return                                                 # the account that worked stays chosen for the tests that follow
            a.label, a.client = label, cl
            await self.ssrf(a, name)
        if not self.has("ssrf:probe", a.path, name):
            a.label, a.client = first

    def real_names(self, a: Address) -> list[str]:
        """Names of things that exist, as the site shows them: headings and the texts of links that carry a number."""
        out: list[str] = []
        res = next(r for lb, _, r in self.sources if lb == a.label)
        for t in list(res.texts.values())[:12]:
            out += re.findall(r"""<h[2-6][^>]*>\s*(?:<a[^>]*>)?\s*([^<>{}\n]{3,50}?)\s*(?:</a>)?\s*</h[2-6]>""", t) + re.findall(r"""<a[^>]+href=["'][^"']*\d["'][^>]*>\s*([^<>{}\n]{3,50}?)\s*</a>""", t)
        from collections import Counter
        return [html.unescape(n) for n, _ in Counter(out).most_common(8)]

    async def existing(self, a: Address, name: str) -> list[dict]:
        """The form says that something does not exist: use the name of a thing that does."""
        r = a.base
        others = [n for n in a.fields if n != name and a.kinds.get(n, "text") in TEXTY and not a.fields[n] and not URLISH.search(n)]
        if r is None or not others or not NOT_KNOWN.search(re.sub(r"<[^>]+>", " ", r.text[:200_000])):
            return []
        return [{others[0]: v} for v in self.real_names(a)]

    async def own_address(self, a: Address, name: str):
        """The listener was not reached: perhaps the check refuses the plain spelling of an internal address only."""
        home = getattr(self.aud, "home", None)
        t = re.search(r"<title>\s*([^<]{6,80}?)\s*</title>", home.text) if home is not None else None
        if not t:
            return
        port = urlparse(self.aud.base).port or 80
        for mode in self.modes(a, name):
            ctl = await self.send(a, {**mode, name: "http://127.0.0.2:1/"}, follow=False)
            if ctl is None or t.group(1) in ctl.text:
                continue
            for h in ("127.0.0.1", "127.0.0.2", "2130706433", "0x7f000001"):
                for p in dict.fromkeys(("", f":{port}")):
                    r = await self.send(a, {**mode, name: f"http://{h}{p}/"}, follow=False)
                    if r is not None and t.group(1) in r.text[:600_000]:
                        self.add(f"ssrf:probe:{a.path}:{name}", f"'{name}' makes the server open addresses on itself (SSRF)", "high", a.url,
                                 f"With 'http://{h}{p}/' in '{name}' ({a.label}{self.said(mode)}) the answer contained this site's own home page, fetched by the server. A closed port gave no such text.",
                                 "Attackers can read services that only listen inside the server: administration pages, databases, cloud metadata.",
                                 "Resolve the host and compare the resulting IP address (every spelling: decimal, hexadecimal, 127.0.0.2) with the private ranges; use a fixed allow-list.", ["CWE-918"], CONF, "high")
                        return

    async def fetched_xml(self, a, name, mode, addr):
        """The server fetches a document for us: when it is XML, does its parser expand entities?"""
        tok, mk = "aegis-" + secrets.token_hex(4) + ".xml", "AEGIS" + secrets.token_hex(3)
        doc = lambda ent, n: ('<?xml version="1.0"?><!DOCTYPE rss [' + ent + f']><rss version="2.0"><channel><title>&{n};</title><link>http://aegis.invalid/</link><description>&{n};</description>'      # noqa: E731
                              f'<item><title>&{n};</title><link>http://aegis.invalid/1</link><description>&{n};</description></item></channel></rss>')
        self.ear.docs[tok] = ("application/xml", doc(f'<!ENTITY x "{mk}">', "x"))
        r = await self.send(a, {**mode, name: f"http://{addr}:{self.ear.port}/{tok}"})
        if r is None or mk not in r.text or "<!ENTITY" in html.unescape(r.text):
            return
        self.ear.docs[tok] = ("application/xml", doc('<!ENTITY y SYSTEM "file:///etc/passwd">', "y"))
        f = await self.send(a, {**mode, name: f"http://{addr}:{self.ear.port}/{tok}"})
        full = f is not None and PASSWD.search(f.text[:400_000])
        self.add(f"probe:xxe:{a.path}:{name}", f"A document fetched through '{name}' is read with entity expansion (XXE)", "high", a.url,
                 "AEGIS gave the address of a small XML file on its own listener. " + ("Its external entity made the page show a world-readable system file (only the fact is stored)." if full else "Its harmless internal entity was expanded in the answer."),
                 "Attackers can make the server read its own files.", "Switch off DTDs and external entities in the XML parser.", ["CWE-611"], CONF if full else LIKELY, "high" if full else "medium")

    async def redirects(self, a: Address, name: str):
        if self.has("probe:redirect", a.path, name):
            return
        own = a.fields.get(name) or ""
        me = urlparse(self.aud.base).netloc
        tries = [EXTERNAL, f"//{HOST}/x", f"https:{HOST}/x", f"/\\{HOST}/x", f"http://{me}@{HOST}/x", f"https://{HOST}/?{own or self.aud.base}", f"https://{me.split(':')[0]}.{HOST}/x"]
        for mode in self.modes(a, name)[:4]:
            for v in tries:
                r = await self.send(a, {**mode, name: v}, follow=False)
                where, how = goes_to(r)
                if where:
                    self.add(f"probe:redirect:{a.path}:{name}", f"Open redirect via '{name}'", "medium", a.url,
                             f"'{v}' in '{name}' ({a.label}{self.said(mode)}) was used as the next address: {how}.", "Attackers can send victims a trusted-looking link that lands on a phishing site.",
                             "Only redirect to relative paths or to an allow-list of known hosts.", ["CWE-601"], CONF, "high")
                    return
                if r is None or (v == tries[1] and a.base is None):
                    break

    async def template(self, a: Address, name: str):
        if self.has("probe:ssti", a.path, name) or self.has("probe:ssti", a.path + ":", name):
            return
        for mode in self.modes(a, name):
            for syn in ("{{3*13}}", "${3*13}", "<%= 3*13 %>", "{3*13}", "#{3*13}"):
                m1, m2 = secrets.token_hex(3), secrets.token_hex(3)
                tok = "aegis-" + secrets.token_hex(4)
                sent_on = {a.caller: f"http://{self.ear.good}:{self.ear.port}/{tok}"} if self.ear and a.caller and a.caller != name else {}      # the server sends the text on: let it send it to AEGIS
                r = await self.send(a, {**mode, **sent_on, name: f"{m1}{syn}{m2}"})
                if r is None:
                    break
                there = self.ear.bodies.pop(tok, "") if sent_on else ""
                if f"{m1}39{m2}" in r.text[:600_000] + there:
                    self.add(f"probe:ssti:{a.path}:{name}", f"'{name}' is evaluated by a template engine (server-side template injection)", "critical", a.url,
                             f"'{syn}' (arithmetic only) between two markers in '{name}' ({a.label}{self.said(mode)}) came back computed: the text is run as a template. Nothing else was sent.",
                             "Template injection normally leads to running any code on the server.", "Never build a template from request text; pass values as data to a fixed template.", ["CWE-1336", "CWE-94"], CONF, "high")
                    return
                if syn == "{{3*13}}" and m1 not in r.text[:600_000] + there:
                    break                                             # the text does not come back in this mode at all: the other spellings would not show either

    async def sql(self, a: Address, name: str):
        if self.has("probe:sqli", a.path, name):
            return
        own = a.fields.get(name) or "1"
        for mode in self.modes(a, name)[:5]:
            plain = await self.send(a, {**mode, name: own})
            if plain is None:
                continue
            one, two = await self.send(a, {**mode, name: own + "'"}), await self.send(a, {**mode, name: own + "''"})
            if one is None or two is None:
                continue
            m = SQL_ERR.search(one.text[:400_000])
            if m and not SQL_ERR.search(plain.text[:400_000]):
                self.add(f"probe:sqli:{a.path}:{name}", f"'{name}' triggers a database error (possible SQL injection)", "high", a.url,
                         f"A single quote in '{name}' ({a.label}{self.said(mode)}) made the page print a database error ({m.group(0)[:50]}).", "An attacker may read or change the database.",
                         "Use parameterised queries / prepared statements; hide database errors from users.", ["CWE-89"])
                return
            if one.status_code >= 500 > plain.status_code and two.status_code < 500:
                self.add(f"probe:sqli:{a.path}:{name}", f"'{name}' breaks when it holds one quote and works again with two (possible SQL injection)", "high", a.url,
                         f"'{name}' ({a.label}{self.said(mode)}): normal value HTTP {plain.status_code}, one single quote HTTP {one.status_code}, two single quotes HTTP {two.status_code}. In a database command two quotes are an ordinary character.",
                         "An attacker may read or change the database.", "Use parameterised queries / prepared statements.", ["CWE-89"])
                return
            if a.method == "GET" and LOOKUP.search(name) and plain.text.lstrip()[:1] in "{[" and plain.text.strip():        # a lookup that swallows its errors: only the clock can tell. The added condition is false, so nothing more is selected.
                pause = [f"{own}%' OR (SELECT 0 FROM (SELECT SLEEP({n}))aeg)-- -" for n in (3, 0)]     # nosec B608 - text sent to the tested address, not a query of ours
                if (t := await self.timed(a, {**mode, name: pause[0]})) >= 2.7 and await self.timed(a, {**mode, name: pause[1]}) < 1.2 and await self.timed(a, {**mode, name: pause[0]}) >= 2.7:
                    self.add(f"probe:sqli:{a.path}:{name}", f"'{name}': SQL injection in a lookup that hides its errors (blind, time-based)", "high", a.url,
                             f"A three-second database pause in '{name}' ({a.label}{self.said(mode)}) delayed the answer twice ({t:.1f} s); the same text with a pause of zero did not. No data was read.",
                             "Attackers can read the whole database through the suggestion list.", "Use parameterised queries, for the text between the % signs as well.", ["CWE-89"], CONF, "high")
                    return
            if not SORTISH.search(name):
                continue
            quoted = [own + f"' AND (SELECT 1 FROM (SELECT SLEEP({n}))aeg)-- -" for n in (3, 0)]     # nosec B608 - text sent to the tested form, not a query of ours
            for bad, zero in (("(SELECT 1 FROM (SELECT SLEEP(3))aeg)", "(SELECT 1 FROM (SELECT SLEEP(0))aeg)"), tuple(quoted),
                              ("(SELECT 1 FROM pg_sleep(3))", "(SELECT 1 FROM pg_sleep(0))")):
                slow = await self.timed(a, {**mode, name: bad})
                if slow < 2.7:
                    continue
                if await self.timed(a, {**mode, name: zero}) < 1.2 and await self.timed(a, {**mode, name: bad}) >= 2.7:
                    self.add(f"probe:sqli:{a.path}:{name}", f"'{name}': SQL injection (blind, time-based)", "high", a.url,
                             f"A three-second database pause in '{name}' ({a.label}{self.said(mode)}) delayed the answer twice ({slow:.1f} s); the same text with a pause of zero did not. No data was read.",
                             "Attackers can read the database piece by piece even though the page shows nothing.", "Use parameterised queries. A column name for sorting cannot be a parameter: choose it from a fixed list.", ["CWE-89"], CONF, "high")
                    return

    async def timed(self, a, values) -> float:
        t = time.monotonic()
        await self.send(a, values)
        return time.monotonic() - t

    def spellings(self, own: str) -> list[str]:
        up, end = "../" * 8, "etc/passwd"
        folder = own.rsplit("/", 1)[0] + "/" if "/" in own and "://" not in own else ""
        out = [up + end, "/" + end, "....//" * 8 + end, quote(up + end, safe="."), quote(quote(up + end, safe="."), safe="."), "..//" * 8 + end, ".././" * 8 + end, "..\\" * 8 + "etc\\passwd", "%2e%2e%2f" * 8 + "etc%2fpasswd", "file:///" + end]
        return ([folder + up + end, folder + "....//" * 8 + end] if folder else []) + out

    async def files(self, a: Address, name: str):
        if self.has("probe:traversal", a.path, name):
            return
        for mode in self.modes(a, name)[:4]:
            for v in self.spellings(a.fields.get(name) or ""):
                r = await self.send(a, {**mode, name: v})
                if r is not None and PASSWD.search(r.text[:300_000]):
                    ctl = await self.send(a, {**mode, name: "aegis-" + secrets.token_hex(3)})
                    if ctl is not None and PASSWD.search(ctl.text[:300_000]):
                        return                                        # the page shows such text anyway (for example saved by an earlier test): it proves nothing about this input
                    self.add(f"probe:traversal:{a.path}:{name}", f"'{name}' reads files outside its folder (path traversal)", "high", a.url,
                             f"'{v[:60]}' in '{name}' ({a.label}{self.said(mode)}) returned a world-readable system file. Only the fact is stored.",
                             "Attackers can read configuration files, source code and secrets on the server.", "Map allowed values to files with a fixed list; resolve the final path and refuse it when it leaves the folder.", ["CWE-22"], CONF, "high")
                    return

    @staticmethod
    def said(mode: dict) -> str:
        return " session" + "".join(f", with {k}={v}" for k, v in mode.items())

    # ---------------------------------------------------------------- XML
    async def tags(self, a: Address) -> list[str]:
        """Element names the program reads: from its source code, or from an example that the site itself shows or offers for download."""
        out: list[str] = []
        for _, _, res in self.sources:
            out += getattr(res, "xml_tags", {}).get(a.url.split("?")[0], [])
        page = (a.form or {}).get("page", "")
        if a.form and a.form.get("id") == "seed":
            page = a.url.split("?")[0]
        out += await self.sample(a, page) if page else []
        for _, _, res in self.sources:
            for u, t in res.texts.items():
                near = u == page or u.split("?")[0] == a.url.split("?")[0]
                if near:
                    out += [t for t in re.findall(r"&lt;([A-Za-z_][\w.-]{0,30})&gt;", t[:200_000])]
                if near or u.lower().split("?")[0].endswith(".xml") or "xml" in res.pages.get(u, {}).get("ctype", ""):
                    t = html.unescape(t[:200_000]) if near else t[:50_000]
                    if "<?xml" in t or not near:
                        part = t[t.find("<?xml"):][:6000] if "<?xml" in t else t[:6000]
                        out += re.findall(r"<([A-Za-z_][\w.-]{0,30})[ >/]", part)
        return list(dict.fromkeys(t for t in out if t.lower() not in ("html", "head", "body", "div", "script", "span", "p", "br", "a", "li", "ul", "pre", "code")))[:14]

    async def sample(self, a, page) -> list[str]:
        """An example file that the import page offers for download shows the elements the program expects."""
        r = await self.req(a.client, page)
        if r is None or "html" not in r.headers.get("content-type", ""):
            return []
        for h in [h for h in crawler.parse_html(r.text[:600_000]).links if re.search(r"(?i)sample|example|template|\.xml\b", h)][:2]:
            u = urljoin(page, h)
            if urlparse(u).netloc != urlparse(self.aud.base).netloc or crawler.UNSAFE_URL.search(u):
                continue
            x = await self.req(a.client, u)
            if x is not None and x.text.lstrip().startswith("<") and "<html" not in x.text[:500].lower():
                return re.findall(r"<([A-Za-z_][\w.-]{0,30})[ >/]", x.text[:6000])
        return []

    def document(self, entity: str, ref: str, tags: list[str]) -> str:
        leaves = tags or ["name", "title", "description", "a", "email", "content"]
        inner = "".join(f"<{t}>&{ref};</{t}>" for t in leaves)
        boxes = tags + [t for t in ("item", "post", "row") if t not in tags]
        body = f"&{ref};" + inner + "".join(f"<{b}>" + "".join(f"<{t}>&{ref};</{t}>" for t in leaves if t != b) + f"</{b}>" for b in boxes)
        return f'<?xml version="1.0"?><!DOCTYPE r [{entity}]><r>{body}</r>'

    async def xml(self, a: Address):
        if self.has("probe:xxe", a.path):
            return
        ways = []
        if a.raw or XMLISH.search(a.path):
            ways.append(("the request body", lambda d: self.raw_xml(a, d)))
        for n in a.files:
            ways.append((f"an uploaded file in '{n}'", lambda d, _n=n: self.send(a, {}, files={_n: ("aegis.xml", d.encode(), "application/xml")})))
        for n in a.fields:
            if a.kinds.get(n, "text") in ("textarea", "text", "") and XMLISH.search(n):
                ways.append((f"the field '{n}'", lambda d, _n=n: self.send(a, {_n: d})))
        if not ways:
            return
        tags = await self.tags(a)
        for where, post in ways[:5]:
            mk = "AEGIS" + secrets.token_hex(6)
            r = await post(self.document(f'<!ENTITY x "{mk}">', "x", tags))
            seen = await self.searched(a, mk) or self.expanded(r, mk) or any([self.expanded(await self.req(a.client, u), mk) for u in self.lists(a)]) if r is not None else False
            hit = False
            if self.ear:
                for addr in self.ear.addresses():
                    tok = "aegis-" + secrets.token_hex(4)
                    await post(self.document(f'<!ENTITY z SYSTEM "http://{addr}:{self.ear.port}/{tok}">', "z", tags))
                    if tok in self.ear.hits:
                        hit, self.ear.good = True, addr
                        break
            file = self.expanded(r, mk) and self.shows_file(await post(self.document('<!ENTITY y SYSTEM "file:///etc/passwd">', "y", tags)))      # only when the text comes straight back: it must not end up saved on a page
            if not hit and not file:                                  # no answer to read and no way out: does the parser at least look for the file we name?
                none = "aegis-none-" + secrets.token_hex(3)
                there = await post(self.document('<!ENTITY y SYSTEM "file:///etc/hostname">', "y", tags))
                gone = await post(self.document(f'<!ENTITY y SYSTEM "file:///{none}">', "y", tags))
                again = await post(self.document('<!ENTITY y SYSTEM "file:///etc/hostname">', "y", tags))
                looks = None not in (r, there, gone, again) and there.status_code == again.status_code and there.status_code < 500 and (gone.status_code != there.status_code or (none in gone.text and "<!ENTITY" not in html.unescape(gone.text))
                                                                                  or (new_error(gone.text, there.text, again.text) and not new_error(r.text, there.text, again.text)) or (XML_FAIL.search(gone.text[:400_000]) and not XML_FAIL.search(there.text[:400_000]) and not XML_FAIL.search(again.text[:400_000])))
            looks = looks if not hit and not file else False
            if seen or hit or file or looks:
                ev = f"AEGIS sent a small XML document in {where} ({a.label} session). " + "The site expanded its harmless internal entity. " * seen + "The XML parser then fetched an address on AEGIS' own listener. " * hit + "An external entity returned a world-readable system file (only the fact is stored)." * file + ("An external entity that names an existing file was accepted, one that names a missing file gave an error: the parser opens the files we name." if looks else "")
                self.add(f"probe:xxe:{a.path}", f"XML sent to {a.path} is read with entity expansion (XXE)", "high", a.url, ev, "Attackers can make the server read its own files or call internal addresses.",
                         "Switch off DTDs and external entities in the XML parser (defusedxml in Python, disallow-doctype-decl in Java, no LIBXML_NOENT in PHP).", ["CWE-611"], CONF if hit or file or looks else LIKELY, "high" if hit or file or looks else "medium")
                return

    @staticmethod
    def shows_file(r) -> bool:
        return r is not None and bool(PASSWD.search(r.text[:400_000]))

    async def yaml(self, a: Address):
        """A YAML text that asks the decoder to wait three seconds, or zero. Only an unsafe decoder obeys; nothing else is run."""
        if self.has("probe:deser", a.path):
            return
        page = html.unescape(re.sub(r"<[^>]+>", " ", a.base.text[:200_000])) if a.base is not None and "html" in a.base.headers.get("content-type", "") else ""
        names = [n for n in a.fields if a.kinds.get(n, "text") in ("textarea", "text", "") and re.search(r"(?i)ya?ml|config|settings|data|import|payload|document|content|body", n)]
        if not re.search(r"(?i)ya?ml", a.path + " ".join([*a.fields, *a.files]) + page + str(self.res_text(a))):
            return
        doc = lambda n: f"!!python/object/apply:time.sleep [{n}]"      # noqa: E731
        ways = [(f"the field '{n}'", lambda d, _n=n: self.send(a, {_n: d})) for n in names] + [(f"an uploaded file in '{n}'", lambda d, _n=n: self.send(a, {}, files={_n: ("aegis.yaml", d.encode(), "application/x-yaml")})) for n in a.files]
        for where, post in ways[:4]:
            took = []
            for n in (0, 3, 0, 3):
                t = time.monotonic()
                await post(doc(n))
                took.append(time.monotonic() - t)
                if n and took[-1] < 2.7:
                    break
            if len(took) == 4 and min(took[1], took[3]) >= 2.7 and max(took[0], took[2]) < 1.5:
                self.add(f"probe:deser:{a.path}:YAML", f"{a.path} rebuilds program objects from YAML text (unsafe deserialisation)", "critical", a.url,
                         f"A YAML text in {where} ({a.label} session) that asks for a three-second pause delayed the answer twice; with a pause of zero it was fast twice. Nothing else was run.",
                         "Attackers can run any code on the server.", "Use yaml.safe_load() (or the safe loader of your language) and update the YAML library.", ["CWE-502"], CONF, "high")
                return

    def res_text(self, a: Address) -> str:
        page = (a.form or {}).get("page", "")
        return next((re.sub(r"<[^>]+>", " ", res.texts[page])[:50_000] + " ".join(re.findall(r'placeholder="([^"]*)"', res.texts[page])) for lb, _, res in self.sources if lb == a.label and page in res.texts), "")

    async def raw_xml(self, a, doc):
        return await self.req(a.client, a.url, "POST", content=doc.encode(), headers={"Content-Type": "application/xml", "X-Requested-With": "XMLHttpRequest"})

    @staticmethod
    def expanded(r, mk) -> bool:
        return r is not None and mk in r.text[:800_000] and "<!ENTITY" not in html.unescape(r.text[:800_000])

    async def searched(self, a: Address, mk: str) -> bool:
        """The site's own search is asked for the first half of the marker: only a saved record can answer with the second half."""
        done = 0
        for _, _, res in self.sources:
            for b, names in res.params.items():
                for n in names:
                    if SEARCH.match(n) and done < 3:
                        done += 1
                        r = await self.req(a.client, b + "?" + urlencode({n: mk[:11]}))
                        if self.expanded(r, mk):
                            return True
        return False

    def lists(self, a: Address) -> list[str]:
        """Where a record that was just imported would show up: the form's page, the home page, and pages about the same things."""
        res = next(r for lb, _, r in self.sources if lb == a.label)
        near = [u for u, i in res.pages.items() if i.get("status") == 200 and not crawler.STATIC_EXT.search(u) and not crawler.UNSAFE_URL.search(u) and not urlparse(u).query]
        return list(dict.fromkeys([(a.form or {}).get("page") or self.aud.base + "/", self.aud.base + "/"] + near))[:6]

    # ---------------------------------------------------------------- sign-in, path parts, sign-out
    async def sign_in(self):
        """A sign-in form that accepts a database condition instead of a password. Compared with a wrong password in the same form."""
        seen, forms = set(), [f for _, _, res in self.sources for f in res.forms]
        entry = self.aud.auth_cfg.login_url if self.aud.auth_cfg else ""     # the address the operator gave: nobody links to an administrator's sign-in page
        if entry:
            async with auth._new_client(verify=not self.aud.auth_cfg.allow_invalid_tls) as c:
                pg = await self.req(c, entry)
            forms += [{**f, "page": entry, "action_url": urljoin(entry, f["action"] or entry)} for f in (crawler.parse_html(pg.text[:400_000]).forms if pg is not None else [])]
        for f in forms:
            pw = [x["name"] for x in f["inputs"] if x["type"] == "password" and x["name"]]
            path = urlparse(f["action_url"]).path
            user = [x["name"] for x in f["inputs"] if x["name"] and x["type"] in TEXTY and not SKIP_FIELD.search(x["name"])]
            if f["method"] != "post" or len(pw) != 1 or not user or len(user) > 2 or path in seen or self.has("probe:sqli-login", path) or re.search(r"(?i)regist|sign-?up|reset|join|forgot", path):
                continue
            seen.add(path)

            async def attempt(u, _f=f, _pw=pw[0], _user=user[0]):
                async with auth._new_client(verify=not (self.aud.auth_cfg and self.aud.auth_cfg.allow_invalid_tls)) as c:
                    hidden = {}
                    if _f.get("page"):
                        pg = await self.req(c, _f["page"])
                        for g in crawler.parse_html(pg.text[:400_000]).forms if pg is not None else []:
                            if _pw in {x["name"] for x in g["inputs"]}:
                                hidden = {x["name"]: x["value"] for x in g["inputs"] if x["name"] and x.get("value")}
                    return await self.req(c, _f["action_url"], "POST", data={**hidden, _user: u, _pw: "aegis-wrong"})
            wrong = await attempt("aegis-nobody")
            if wrong is None:
                continue
            for u in ("' OR '1'='1' -- ", "' OR 1=1 -- ", "admin' -- ", "admin'#", "' OR 1=1 LIMIT 1 -- ", "') OR 1=1 -- "):
                r = await attempt(u)
                if r is None:
                    continue
                if wrong.status_code < 500 and (m := SQL_ERR.search(r.text[:300_000])) and not SQL_ERR.search(wrong.text[:300_000]):
                    self.add(f"probe:sqli:{path}:{user[0]}", f"The sign-in field '{user[0]}' triggers a database error (possible SQL injection)", "high", f["action_url"], f"A quote in '{user[0]}' made the page print a database error ({m.group(0)[:50]}).",
                             "An attacker may read the database or sign in without a password.", "Use parameterised queries.", ["CWE-89"])
                if r.status_code < 400 and not has_password(r.text) and str(r.url) != str(wrong.url) and not LOGINISH.search(str(r.url)) and (has_password(wrong.text) or wrong.status_code >= 400 or LOGINISH.search(str(wrong.url))):
                    self.add(f"probe:sqli-login:{path}", "Sign-in can be bypassed with an injection payload (SQL)", "critical", f["action_url"],
                             f"A wrong password led back to the sign-in page. The text {u!r} as '{user[0]}' with the same wrong password opened {urlparse(str(r.url)).path}. No real account name or password was used.",
                             "Anyone can sign in as any user, administrators included, without a password.", "Use parameterised queries and compare password hashes in code.", ["CWE-89"], CONF, "high")
                    break

    async def path_parts(self):
        """Numbers inside the address (/post/12) go into the same database queries as ?id=12; folders of pictures and scripts may hand out other files."""
        shapes: dict = {}
        folders: dict = {}
        for label, cl, res in self.sources:
            for u, i in res.pages.items():
                p = urlparse(u).path
                if i.get("status") == 200 and not crawler.UNSAFE_URL.search(u):
                    for m in re.finditer(r"/(\d{1,9})(?=/|$)", p):
                        shapes.setdefault(re.sub(r"\d+", "#", p), (label, cl, u, p[:m.start(1)], m.group(1), p[m.end(1):]))
            for u in list(res.scripts) + list(res.pages) + re.findall(r"""(?:src|href)=["'](/[\w./-]+\.(?:css|js|png|jpe?g|svg|ico|webp|pdf))""", " ".join(list(res.texts.values())[:12])):
                p = urlparse(urljoin(self.aud.base + "/", u))
                if p.netloc == urlparse(self.aud.base).netloc and crawler.STATIC_EXT.search(p.path) and p.path.count("/") >= 2:
                    folders.setdefault("/" + p.path.split("/")[1] + "/", (label, cl))
        for shape, (label, cl, u, pre, n, post) in list(shapes.items())[:12]:
            if self.has("probe:sqli", shape) or any(r.startswith("probe:sqli:" + pre) for r in self.known):
                continue
            at = lambda v: self.aud.base + pre + quote(v, safe="") + post      # noqa: B023, E731
            plain = await self.req(cl, self.aud.base + pre + n + post)
            if plain is None or plain.status_code >= 400:
                continue
            q = await self.req(cl, at(n + "'"))
            err = q is not None and SQL_ERR.search(q.text[:300_000])
            yes, no, yes2 = [await self.req(cl, at(v)) for v in (f"{n} AND 7=7", f"{n} AND 7=8", f"{n} AND 8=8")]
            asks = None not in (yes, no, yes2) and yes.status_code == plain.status_code == yes2.status_code and auth._similar(yes.text, plain.text) and auth._similar(yes2.text, plain.text) \
                and (no.status_code != plain.status_code or not auth._similar(no.text, plain.text))
            if err or asks:
                self.add(f"probe:sqli:{pre}#{post}:path", f"The number in {pre}#{post} goes into a database query (SQL injection)", "high", u,
                         f"({label} session) " + (f"A single quote after the number made the page print a database error ({err.group(0)[:50]})." if err else f"'{n} AND 7=7' and '{n} AND 8=8' gave the normal page, '{n} AND 7=8' did not: the database answered the question."),
                         "An attacker can read the database through the address line.", "Convert the number to an integer first and use parameterised queries.", ["CWE-89"], CONF if asks else LIKELY, "high" if asks else "medium")
        for fo, (label, cl) in list(folders.items())[:6]:
            for v in ("..%2f" * 8 + "etc/passwd", "%2e%2e/" * 8 + "etc/passwd", "..%252f" * 8 + "etc/passwd", ".%2e/" * 8 + "etc/passwd", "/etc/passwd"):
                r = await self.raw_req(cl, self.aud.base + fo + v)
                if r is not None and PASSWD.search(r.text[:300_000]):
                    self.add(f"probe:traversal:{fo}:path", f"Addresses under {fo} can leave their folder (path traversal)", "high", self.aud.base + fo, f"'{fo}{v[:30]}...' returned a world-readable system file. Only the fact is stored.",
                             "Attackers can read configuration files, source code and secrets on the server.", "Let the web server hand out static files, or resolve the final path and refuse it when it leaves the folder.", ["CWE-22"], CONF, "high")
                    break

    async def sign_out(self):
        """The log-out address often takes a next page. Tested with a visit of its own that is not signed in, so that no other test loses its session."""
        todo: dict = {}
        for _, _, res in self.sources:
            for u, names in res.logout_params.items():
                todo.setdefault(u, set()).update(names)
            for u in list(res.unsafe_seen):
                u = u if isinstance(u, str) else str(u)
                if re.search(r"(?i)log-?out|sign-?out", u):
                    todo.setdefault(urljoin(self.aud.base + "/", u).split("?")[0], set()).update(dict(parse_qsl(urlparse(u).query)))
        for u, names in list(todo.items())[:3]:
            for name in list(dict.fromkeys([*sorted(names)[:4], "next", "redirect", "url", "return", "returnTo", "return_url", "redirect_uri", "continue"])):
                if self.has("probe:redirect", urlparse(u).path):
                    break
                async with auth._new_client(verify=not (self.aud.auth_cfg and self.aud.auth_cfg.allow_invalid_tls)) as c:
                    await self.redirects(Address("GET", u.split("?")[0], {name: ""}, label="anonymous", client=c), name)

    async def private_lists(self):
        """An address that says 'drafts' or 'private' and carries a person's number. A visitor without login should get nothing there, whatever the number."""
        from . import access
        shapes: dict = {}
        for _, _, res in self.sources:
            for u in list(res.pages) + sorted(res.api_urls):
                p = urlparse(u).path
                if PRIVATE.search(p) and re.search(r"/\d+(/|$)", p) and not crawler.UNSAFE_URL.search(p):
                    shapes.setdefault(re.sub(r"/\d+(?=/|$)", "/{id}", p, count=1), set()).add(re.search(r"/(\d+)(?=/|$)", p).group(1))
            for t in res.path_templates:
                p = urlparse(t).path
                if PRIVATE.search(p):
                    shapes.setdefault(p.replace("{}", "{id}"), set())
        for shape, ids in list(shapes.items())[:6]:
            shown, proof = [], ""
            for i in list(dict.fromkeys([*sorted(ids)[:6], *map(str, range(1, 13))]))[:14]:
                u = self.aud.base + shape.replace("{id}", i)
                r = await self.req(self.aud.client, u)
                if self.refused(r) or r.status_code >= 400 or has_password(r.text):
                    continue
                shown.append((i, re.sub(r"\s+", " ", re.sub(r"(?is)<(script|style|nav|header|footer)\b.*?</\1>|<[^>]+>|\d+", " ", r.text))))
                for h in [h for h in crawler.parse_html(r.text[:600_000]).links if "?" in h][:12] if not proof else []:
                    full = crawler.normalise(urljoin(u, h))
                    if urlparse(full).netloc != urlparse(self.aud.base).netloc or crawler.UNSAFE_URL.search(full):
                        continue
                    bare = await self.req(self.aud.client, full.split("?")[0])
                    if bare is not None and bare.status_code in (401, 403) and access._body_ok(await self.req(self.aud.client, full)):
                        proof = urlparse(full).path
                        break
            if len({t for _, t in shown}) >= 2 and len(shown) >= 2:
                self.add(f"access:private-list:{shape}", f"{shape} shows other people's private records to anyone", "high", self.aud.base + shape.replace("{id}", shown[0][0]),
                         f"Without a login, {len(shown)} different numbers each opened a page of somebody's private records. " + (f"A link found there opened {proof}, which refuses visitors who come without that link." if proof else "The address itself calls them private."),
                         "Anyone can read unpublished or private records by counting through the numbers.", "Ask for a login and compare the number in the address with the signed-in person. A key in a link must be random, not made from numbers.", ["CWE-639", "CWE-862"],
                         CONF if proof else LIKELY, "high" if proof else "medium", cat="access-control")

    # ---------------------------------------------------------------- pages that give away too much
    @staticmethod
    def gives_away(r) -> str:
        if r is None or r.status_code >= 400 and not TRACE.search(r.text[:200_000]):
            return ""
        kind, raw = r.headers.get("content-type", "").lower(), r.content[:16]
        if raw.startswith((b"PK\x03\x04", b"\x1f\x8b", b"SQLite format 3")) and not re.search(r"(?i)officedocument|epub", kind):
            return "an archive or database file"
        t = apiexpo.without_public_keys(r.text[:400_000])
        if "html" in kind:                                             # manuals show examples of settings and errors: what stands in a code box is not this site's own data
            t = re.sub(r"(?is)<(pre|code|textarea|script|style)\b.*?</\1>", " ", t)
        if DUMP.search(t):
            return "a database dump"
        found = SECRET.findall(t) + (JSON_SECRET.findall(t) if "json" in kind or t.lstrip()[:1] in "{[" else [])
        names = sorted({n.lower() for n, v in found if not PLACEHOLDER.search(v)})
        if "json" in kind or t.lstrip()[:1] in "{[":
            keys = {k.lower() for k in re.findall(r"""["']([\w.]{2,40})["']\s*:""", t[:60_000])}
            if len(set_up := sorted(keys & SETUP)) >= 3:
                return "the program's own settings (" + ", ".join(set_up[:5]) + ")"
        if names:
            return "values named " + ", ".join(names[:4])
        return "a developer error page with program details" if TRACE.search(t) else ""

    async def open_data(self, a: Address):
        """The same address as a visitor without login, once per word the program knows, and once with a very long value."""
        answer = None
        if a.method != "GET":
            return answer
        anon = self.aud.client
        cases = [{}] + [{n: w} for n, ws in a.options.items() for w in ws if not NO_WORD.search(w)][:12] + [{n: "A" * 300} for n in list(a.fields)[:4]]
        for case in cases:
            q = urlencode({**({} if case else a.fields), **case})
            u = a.url.split("?")[0] + ("?" + q if q else "")
            r = await self.req(anon, u)
            what = self.gives_away(r) if not self.refused(r) else ""
            answer = answer or r
            if what:
                show = "".join(f"?{k}={v[:20]}" for k, v in case.items())
                self.add(f"exposed:data:{a.path}{show}", f"{a.path}{show} gives any visitor {what}", "medium" if "error page" in what else "high", u[:300],
                         f"Opened without login: HTTP {r.status_code}, {len(r.content)} bytes, containing {what}. The values are not stored.", "Anyone on the internet can read it; keys and passwords open other systems.",
                         "Remove the page from the live site or ask for an administrator login; change every key that was visible.", ["CWE-200", "CWE-306"], CONF if "error page" not in what else LIKELY, "high", cat="exposure")
        return answer

    async def plain_addresses(self):
        """Addresses without any input (a backup, a debug page) that the scan knows from links or from the source code."""
        seen, folder = set(), {}
        for _, _, res in self.sources:
            for u in sorted(res.api_urls) + list(res.pages):
                p = urlparse(u).path
                fo = p.split("/")[1] if p.count("/") > 1 else ""
                if p in seen or urlparse(u).query or crawler.UNSAFE_URL.search(u) or crawler.STATIC_EXT.search(p) or len(seen) > 110 or fo and folder.get(fo, 0) >= 15:
                    continue
                seen.add(p)
                folder[fo] = folder.get(fo, 0) + 1
                r = await self.open_data(Address("GET", u, {}))
                for label, cl, _ in self.sources[1:4] if self.refused(r) else []:
                    r = await self.req(cl, u)
                    if not self.refused(r):
                        self.shown_to(u, label, r)
                        break
                else:
                    label, cl = "anonymous", self.aud.client
                for n in asked_names(r):
                    self.asked.append((Address("GET", u, {n: "1"}, label=label, client=cl), [(label, cl)]))

    def shown_to(self, u: str, label: str, r):
        """A signed-in page that prints the program's own keys in full: whoever gets one administrator session also gets every other system."""
        what = self.gives_away(r)
        names = [n for n in re.findall(r"[\w-]+", what.split("named ", 1)[-1]) if SERVER_KEY.search(n)] if "named " in what else []
        if not names:
            return
        p, chief = urlparse(u).path, self._priv(label)
        self.add(f"exposed:keys-in-full:{p}", f"{p} shows the program's own keys in full to {'an administrator' if chief else 'an ordinary account'}", "medium" if chief else "high", u,
                 f"Signed in as '{label.replace('logged in as ', '')}', the page printed values named {', '.join(names[:4])}. The values are not stored.",
                 "One stolen session, or one script injection, gives away the keys of the payment, mail or login system as well.",
                 "Never print a stored key again: show the last four characters and offer 'replace'. Keep keys in the server's environment or a secret store.", ["CWE-200", "CWE-522"], CONF, "medium", cat="exposure")

    # ---------------------------------------------------------------- run
    async def go(self):
        todo = self.addresses()
        await self.sign_in()
        await self.sign_out()
        await self.path_parts()
        await self.plain_addresses()
        await self.private_lists()
        names = 0
        have = {(a.path, n) for a, _ in todo for n in a.fields}
        todo += [(a, who) for a, who in self.asked if not any((a.path, n) in have for n in a.fields)][:20]
        for a, who in todo:
            await self.settle(a, who)
            await self.open_data(a)
            await self.xml(a)
            await self.yaml(a)
            for n in [x for x in a.fields if not BUTTON.match(x) and a.kinds.get(x, "text") not in ("file", "password", "submit", "button", "checkbox", "radio")][:14]:
                names += 1
                fixed = bool(a.options.get(n))
                if URLISH.search(n):
                    await self.ssrf_as_anyone(a, n, who)
                if GOISH.match(n):
                    await self.redirects(a, n)
                if FILEISH.search(n) or re.search(r"\.\w{2,4}$", a.fields.get(n) or ""):
                    await self.files(a, n)
                if not fixed and (TEMPLATEISH.search(n) or a.kinds.get(n) == "textarea" or len(a.options) > 0):
                    await self.template(a, n)
                await self.sql(a, n)
        return len(todo), names


_NAME = r"""["'`]?([a-z][\w-]{1,24})["'`]?"""
ASKED = [re.compile(r"(?i)" + _NAME + r"\s+(?:parameter|param|argument)\s+(?:is\s+)?(?:missing|required)\b"),
         re.compile(r"(?i)\b(?:missing|no|provide|requires?)\s+(?:an?\s+|the\s+)?(?:required\s+)?" + _NAME + r"\s+(?:query\s+)?(?:parameter|param|argument)\b"),
         re.compile(r"(?i)\b(?:parameter|param|argument)\b[\s:]*" + _NAME + r"\s+(?:is\s+)?(?:missing|required)\b"),
         re.compile(r"(?i)\bmissing\s+(?:required\s+)?(?:parameter|param|argument)s?\s*:?\s*" + _NAME)]


def asked_names(r) -> list[str]:
    """The name of the missing value, when a short answer says it: 'Missing url parameter', 'file is required', {"error": "Missing parameter: id"}."""
    if r is None or len(r.text) > 3000:
        return []
    t = re.sub(r"<[^>]+>", " ", html.unescape(r.text))
    got = [x for rx in ASKED for x in rx.findall(t)]
    return [n for n in dict.fromkeys(got) if n.lower() not in ("required", "query", "a", "the", "or", "invalid", "parameter", "is")][:3]


def new_error(text: str, *others: str) -> bool:
    """An error word that this answer has and the others do not (the pages are otherwise the same form)."""
    words = lambda t: {w.lower() for w in re.findall(r"(?i)\b(?:error|failed?|failure|invalid|exception|warning)\b[ :]*\w*", t[:600_000])}      # noqa: E731
    return bool(words(text) - set().union(*map(words, others)))


def has_password(text: str) -> bool:
    return bool(re.search(r"""(?i)type=["']?password""", text[:600_000]))


def goes_to(r) -> tuple[bool, str]:
    """Does this answer send the browser to AEGIS' never-existing host? By header, by a refresh tag or by a script on the page."""
    if r is None:
        return False, ""
    loc = r.headers.get("location", "")
    if r.is_redirect and _host(loc) == HOST:
        return True, f"HTTP {r.status_code}, Location: {loc}"
    t = html.unescape(r.text[:200_000])
    m = re.search(r"""(?i)http-equiv=["']?refresh["']?[^>]*url=([^"'>\s]+)""", t)
    if m and _host(m.group(1)) == HOST:
        return True, "a refresh tag on the page leads there"
    m = re.search(r"""location(?:\.href)?\s*=\s*["']([^"']+)["']""", t)
    if m and _host(m.group(1)) == HOST:
        return True, "a script on the page leads there"
    return False, ""


def _host(loc: str) -> str:
    """The host a browser would open. Browsers read '\\' as '/', and 'https:name' as 'https://name'."""
    loc = unquote(loc.strip()).replace("\\", "/")
    loc = re.sub(r"^(https?):/{0,1}(?=[^/])", r"\1://", loc)
    return (urlparse(loc).hostname or "") if "//" in loc else ""


async def run(aud) -> tuple[list, str]:
    cfg = getattr(aud, "auth_cfg", None)
    if not (cfg and cfg.write_approved and (cfg.manifest or {}).get("disposable")):
        return [], "not run: it submits forms, so it needs the approval for writing tests and a target marked as disposable"
    sources = [("anonymous", aud.client, aud.crawl_res)] if aud.crawl_res else []
    sources += [(f"logged in as {k}", s.client, r) for k, (s, r) in aud._auth.items()]
    if not sources:
        return [], "not run: nothing was crawled"
    d = Deep(aud, sources)
    note, a, n = "", 0, 0
    try:
        a, n = await d.go()
    except ScopeError as e:
        note = f"; stopped early: {e}"
    finally:
        if d.ear:
            d.ear.close()
    return d.out, f"{a or 'some'} addresses and forms, {n or 'many'} inputs tested in every mode the site offers; {d.n} requests" + note + ("" if d.local else "; tests that need AEGIS' own listener (SSRF, blind XXE) were NOT possible: the target is not on this machine")
