"""Scope-bound site crawler.

Follows links breadth-first inside the authorised scope and records every page,
form, script and query parameter it finds. Rules that keep it safe on a client's
live site:

* every request goes through ScopeGuard (hosts, excluded paths, rate limit, redirects)
* GET only - forms are RECORDED, never submitted
* links that look state-changing (logout, delete, cancel, checkout ...) are not followed
* hard limits on pages, depth, and wall-clock time; the result says which limit stopped it
* 'not crawled' items are listed with the reason, never silently dropped
"""
from __future__ import annotations

import asyncio
import hashlib
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, urlunparse, parse_qsl, urlencode

from ..models import Finding, Verification as V
from ..scope import ScopeError

CONF, LIKELY, MANUAL = V.CONFIRMED.value, V.LIKELY.value, V.NEEDS_MANUAL.value

# Links matching this are never requested: a GET on them can change data or end a session.
_SWITCH = r"(phpids|enable\w*|disable\w*|activate|toggle\w*|clear\w*|empty\w*|flush|install\w*|switch\w*|turn_?o(n|ff))"
SWITCH_NAME = re.compile(r"(?i)^" + _SWITCH + "$")                     # an input that turns a setting on or off, by its name
SWITCH_LINK = re.compile(r"(?i)[?&]" + _SWITCH + "(=|&|$)")
UNSAFE_URL = re.compile(
    r"(?i)(log-?out|sign-?out|signoff|logoff|delete|remove|destroy|unsubscribe|deactivate|cancel|revoke|purge|wipe|"
    r"uninstall|clear-?cache|reset|checkout|add-?to-?cart|/cart/add|/pay(ment)?\b|/buy\b|/order/(place|confirm)|approve|reject|"
    r"create-?db|reset-?db|init-?db|/setup(\.php)?(\b|$)|/delete|[?&](action|op|do)=(delete|remove|del|destroy|logout|cancel)|"
    r"[?&]" + _SWITCH + r"(=|&|$))")   # a GET link that switches a setting must never be followed by a scanner
STATIC_EXT = re.compile(r"(?i)\.(png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|avi|mov|pdf|zip|gz|tgz|tar|7z|rar|exe|msi|dmg|iso|docx?|xlsx?|pptx?|css|map)(\?|$)")
TRACKING = re.compile(r"(?i)^(utm_|fbclid|gclid|mc_|_ga)")
LOGIN_HINT = re.compile(r"(?i)(log ?in|sign ?in|password)")

ERROR_SIGNS = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python stack trace"),
    (re.compile(r"(?i)(?:\b|\\t)at [\w.$/]+\(\w+\.java:\d+\)"), "Java stack trace"),
    (re.compile(r"(?i)(Warning|Fatal error|Parse error|Notice): .{3,120} in (/|[A-Z]:\\)[^\s]+ on line \d+"), "PHP error with file path"),
    (re.compile(r"(?i)You have an error in your SQL syntax|SQLSTATE\[|ORA-\d{5}|Unclosed quotation mark|PG::\w+Error|sqlite3\.OperationalError|syntax error at or near"), "database error text"),
    (re.compile(r"(?i)Server Error in '/' Application|System\.\w+Exception:|ASP\.NET is configured to show verbose"), "ASP.NET error page"),
    (re.compile(r"(?i)Whoops, looks like something went wrong|Symfony\\Component|Illuminate\\\w+"), "framework debug page"),
]
INTERNAL_IP = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
COMMENT_HINT = re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token|credential|todo|fixme|hack|debug|internal|backdoor)")


# A form that wipes or restores the whole application. It is taken out of the page while the page is read, so that no test can ever send it, whatever its approval.
WIPES = re.compile(r"(?i)(reset|restore|re-?initiali[sz]e|re-?create|clear|erase|delete|truncate|drop|wipe|purge)[\s_-]*(the[\s_-]*|all[\s_-]*|whole[\s_-]*|to[\s_-]*)*(data-?base|db|lab|demo|everything|all\b|data\b|tables?|application|app\b|site\b|system|defaults?|factory|settings)"
                   r"|(data-?base|db|lab|factory|demo)[\s_-]*(reset|wipe|restore)|confirm[\s_-]*(reset|wipe|erase)|uninstall|shut[\s_-]*down|\bwipe\b|factory")


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.scripts, self.forms, self.comments, self.media = [], [], [], [], []
        self.title, self._in_title, self._form = "", False, None
        self.wiping: list = []                                   # forms that wipe or restore the application: known, never sent
        self._field = None                                       # the <select> or <textarea> being read, so its first choice or its text becomes the value a browser would send

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        jump = re.search(r"""location(?:\.href)?\s*=\s*["']([^"']+)["']|(?:window\.open|location\.assign)\(\s*["']([^"']+)["']""", a.get("onclick", "")) if a.get("onclick") else None
        if jump or a.get("data-href"):                              # rows and cards that open a page by script instead of a link
            self.links.append((jump.group(1) or jump.group(2)) if jump else a["data-href"])
        if tag in ("a", "area") and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("iframe", "frame") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag in ("img", "source", "video", "audio", "embed", "object") and "?" in (a.get("src") or a.get("data") or ""):
            self.media.append(a.get("src") or a["data"])          # a picture address with a parameter (image proxies, download handlers) is an input like any other
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url=(\S+)", a.get("content", ""), re.I)
            if m:
                self.links.append(m.group(1).strip("'\""))
        elif tag == "title":
            self._in_title = True
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": [], "id": a.get("id", "")}
            self._said = ""
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None and not a.get("name"):
            self._said += " " + a.get("value", "")
        elif tag in ("input", "select", "textarea", "button") and self._form is not None and a.get("name"):
            self._form["inputs"].append({"name": a["name"], "type": (a.get("type") or tag).lower(), "value": a.get("value", ""),
                                         "autocomplete": a.get("autocomplete", "").lower(), **({"min": a["min"]} if a.get("min") else {})})
            if tag in ("select", "textarea"):
                self._field = self._form["inputs"][-1]
        elif tag == "option" and self._field is not None and self._field["type"] == "select" and a.get("value") and (not self._field["value"] or "selected" in a):
            self._field["value"] = a["value"]
        if tag == "option" and self._field is not None and self._field["type"] == "select" and a.get("value"):
            self._field.setdefault("options", []).append(a["value"])

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "form":
            self._close_form()
        elif tag in ("select", "textarea"):
            self._field = None

    def _close_form(self):
        f = self._form
        if f in self.forms and f["method"] == "post" and WIPES.search(" ".join([f["action"], f["id"], self._said] + [f"{x['name']} {x['value'][:80]}" for x in f["inputs"] if x["type"] in ("submit", "button", "hidden")])):
            self.wiping.append(self.forms.pop(next(i for i, g in enumerate(self.forms) if g is f)))
        self._form = self._field = None

    def close(self):
        super().close()
        self._close_form()

    def handle_data(self, data):
        if self._form is not None and self._field is None and len(self._said) < 400:
            self._said += " " + data.strip()
        if self._in_title and len(self.title) < 200:
            self.title += data.strip()
        if self._field is not None and self._field["type"] == "textarea" and data.strip() and len(self._field["value"]) < 5000:
            self._field["value"] += data

    def handle_comment(self, data):
        self.comments.append(data)


SCRIPT_JUMP = re.compile(r"""\blocation(?:\.href)?\s*=\s*["'`](/[\w./?=&%-]{1,160})(?=["'`#])""")      # location.href = '/page'  or  '/page#' + something


def parse_html(text: str) -> _Parser:
    p = _Parser()
    try:
        p.feed(text)
        p.close()
    except Exception:          # malformed HTML must never stop a crawl
        pass
    return p


def normalise(url: str) -> str:
    p = urlparse(url)
    q = "&".join(f"{k}={v}" for k, v in sorted(parse_qsl(p.query, keep_blank_values=True)) if not TRACKING.match(k))
    path = re.sub(r"/{2,}", "/", p.path or "/")
    return urlunparse((p.scheme, p.netloc.lower(), path, "", q, ""))


@dataclass
class CrawlResult:
    label: str = "anonymous"
    pages: dict = field(default_factory=dict)       # url -> {status, depth, ctype, title, size, hash}
    forms: list = field(default_factory=list)       # {page, action, method, inputs}
    params: dict = field(default_factory=lambda: defaultdict(set))   # url(no query) -> {param names}
    header_seeds: dict = field(default_factory=dict)
    cookie_seeds: dict = field(default_factory=dict)         # url -> cookie names the endpoint reads (operator-supplied)
    post_endpoints: set = field(default_factory=set)         # operator-supplied POST endpoints with no known fields (XML/JSON bodies)
    choices: dict = field(default_factory=dict)              # url(no query) -> {param: [words the program compares it with]} (from the source code)
    xml_tags: dict = field(default_factory=dict)             # url(no query) -> element names the program reads from XML (from the source code)
    logout_params: dict = field(default_factory=dict)        # log-out address -> its parameters: tested last, with a session of its own
    delete_calls: list = field(default_factory=list)         # (url, method, names) of delete addresses known from the source code: only ever used on AEGIS' own test records
    form_defaults: dict = field(default_factory=dict)                # url(no query) -> [(field, harmless default)] of a GET form, so probes send the whole form, button included
    param_urls: dict = field(default_factory=dict)  # normalised url with query -> page that linked it
    scripts: set = field(default_factory=set)
    external: set = field(default_factory=set)
    skipped: Counter = field(default_factory=Counter)
    unsafe_seen: list = field(default_factory=list)
    limit_hit: str = ""
    errors: int = 0
    texts: dict = field(default_factory=dict)       # url -> body (kept for analysis, trimmed)
    path_templates: set = field(default_factory=set)      # GET paths with ONE {parameter} from a public API description, e.g. https://h/users/v1/{}
    api_urls: set = field(default_factory=set)      # XHR/fetch GET endpoints the page's JavaScript called (browser pass)

    def summary(self) -> str:
        sk = ", ".join(f"{n} {k}" for k, n in self.skipped.most_common()) or "none"
        lim = f"; STOPPED by {self.limit_hit} (more pages may exist)" if self.limit_hit else "; ran to completion"
        return (f"{self.label}: {len(self.pages)} pages fetched, {len(self.forms)} forms, {len(self.scripts)} scripts, "
                f"{len(self.external)} out-of-scope links not followed; not crawled: {sk}{lim}")


async def crawl(aud, client, seeds: list[str], label="anonymous", max_pages=150, max_depth=4, max_seconds=420,
                extra_seed_sources=True) -> CrawlResult:
    """Breadth-first crawl using the auditor's ScopeGuard. `client` carries cookies/headers (anonymous or logged-in)."""
    g = aud.g
    res = CrawlResult(label=label)
    t0 = time.monotonic()
    seen: set[str] = set()
    variants: Counter = Counter()
    shapes: Counter = Counter()

    def shape(u: str) -> str:
        return re.sub(r"\d+", "#", urlparse(u).path)

    queue: list[tuple[str, int]] = []
    slowdowns = misses = 0          # server-protection brake: 429/503 answers and consecutive failures

    def enqueue(u: str, depth: int, via_link=True):
        try:
            u = normalise(urljoin(aud.base + "/", u))
        except ValueError:
            return
        p = urlparse(u)
        if p.scheme not in ("http", "https") or not p.hostname:
            return
        if not g.host_allowed(p.hostname):
            res.external.add(p.hostname)
            return
        if STATIC_EXT.search(u):
            res.skipped["static files"] += 1
            return
        if UNSAFE_URL.search(u):
            res.skipped["state-changing-looking links"] += 1
            if len(res.unsafe_seen) < 20:
                res.unsafe_seen.append(u)
            return
        if u in seen:
            return
        # many different query strings on one path (calendars, filters) would explode the crawl
        key = (p.netloc, p.path, tuple(sorted(k for k, _ in parse_qsl(p.query))))
        variants[key] += 1
        if variants[key] > 4:
            res.skipped["repeated query variants"] += 1
            return
        seen.add(u)
        queue.append((u, depth))

    for s in seeds:
        enqueue(s, 0)
    if extra_seed_sources:
        for path in ("/robots.txt", "/sitemap.xml"):
            r = await aud.get(aud.base + path, client=client)
            if r is None or r.status_code != 200:
                continue
            if path.endswith("robots.txt"):
                for ln in r.text.splitlines()[:300]:
                    m = re.match(r"(?i)\s*(?:allow|disallow|sitemap)\s*:\s*(\S+)", ln)
                    if m and "*" not in m.group(1) and m.group(1) != "/":
                        enqueue(m.group(1), 1)
            else:
                for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r.text)[:200]:
                    enqueue(loc, 1)

    i = 0
    while i < len(queue):
        if len(res.pages) >= max_pages:
            res.limit_hit = f"page limit ({max_pages})"
            break
        if time.monotonic() - t0 > max_seconds:
            res.limit_hit = f"time limit ({max_seconds}s)"
            break
        k = min(range(i, len(queue)), key=lambda n: (min(shapes[shape(queue[n][0])], 3), queue[n][1]))      # kinds of pages not seen yet go first: forty share links must not use up the page limit
        queue[i], queue[k] = queue[k], queue[i]
        url, depth = queue[i]
        shapes[shape(url)] += 1
        i += 1
        try:
            r = await aud.get(url, client=client)
        except ScopeError:
            res.skipped["excluded by scope"] += 1
            continue
        if r is None:
            res.errors += 1
            misses += 1
            if misses >= 8:
                res.limit_hit = "target stopped responding (8 failures in a row) - crawl stopped so as not to harm the site"
                break
            continue
        misses = 0
        if r.status_code in (429, 503):
            slowdowns += 1
            if slowdowns >= 5:
                res.limit_hit = f"server answered HTTP {r.status_code} five times (asking clients to slow down) - crawl stopped so as not to harm the site"
                break
            try:
                wait = min(30.0, float(r.headers.get("retry-after", "")))
            except ValueError:
                wait = 2.0 * slowdowns
            await asyncio.sleep(wait)
            aud.g.scope.max_rps = max(0.5, aud.g.scope.max_rps / 2)       # halve the request rate for the rest of the scan
            res.skipped["pages that answered 429/503"] += 1
            continue
        ctype = r.headers.get("content-type", "").split(";")[0].strip().lower()
        info = {"status": r.status_code, "depth": depth, "ctype": ctype, "size": len(r.content), "title": "", "cache": r.headers.get("cache-control", ""), "final_url": str(r.url) if str(r.url) != url else ""}
        res.pages[url] = info
        if not any(k in ctype for k in ("html", "xml", "json", "text/plain", "csv")):
            continue
        text = r.text[:600_000]
        if "html" not in ctype:
            info["hash"] = hashlib.sha1(text.encode(errors="ignore"), usedforsecurity=False).hexdigest()[:12]
            res.texts[url] = text[:60_000]
            continue
        info["hash"] = hashlib.sha1(text.encode(errors="ignore"), usedforsecurity=False).hexdigest()[:12]
        res.texts[url] = text
        p = parse_html(text)
        info["title"] = p.title
        info["comments"] = [c.strip()[:160] for c in p.comments if COMMENT_HINT.search(c)][:3]
        for s in p.scripts:
            res.scripts.add(urljoin(url, s))
        if p.wiping:
            res.skipped["forms that reset or wipe the application (never sent)"] += len(p.wiping)
        for f in p.forms:
            f = dict(f)
            f["page"], f["action_url"] = url, normalise(urljoin(url, f["action"] or url))
            res.forms.append(f)
            pick = [x for x in f["inputs"] if x["type"] == "select" and x.get("options")]
            if f["method"] == "get" and pick and depth < max_depth and all(x["type"] in ("select", "hidden", "submit", "button") for x in f["inputs"]):      # a drop-down that opens a page: choose its first entry, as a visitor would
                enqueue(f["action_url"].split("?")[0] + "?" + urlencode({x["name"]: x["options"][0] if x["type"] == "select" and x.get("options") else x.get("value", "") for x in f["inputs"] if x["type"] in ("select", "hidden")}), depth + 1)
        if r.is_redirect and r.headers.get("location"):
            enqueue(urljoin(url, r.headers["location"]), depth + 1)
        for m in p.media + (p.links if depth >= max_depth else []):    # not fetched as pages, but their parameters are tested
            full = normalise(urljoin(url, m))
            pu = urlparse(full)
            if pu.query and pu.netloc == urlparse(aud.base).netloc and not UNSAFE_URL.search(full) and len(res.api_urls) < 200:
                res.api_urls.add(full)
        if depth >= max_depth:
            if p.links:
                res.skipped["beyond depth limit"] += len(p.links)
            continue
        for ln in p.links + [m for m in SCRIPT_JUMP.findall(text) if "?" not in m][:20]:
            if ln.startswith(("mailto:", "tel:", "javascript:", "#", "data:")):
                continue
            enqueue(ln, depth + 1)
    left = len(queue) - i
    if left > 0:
        res.skipped["queued but not reached"] += left
    for u in list(res.pages):
        p = urlparse(u)
        if p.query:
            res.params[urlunparse((p.scheme, p.netloc, p.path, "", "", ""))].update(k for k, _ in parse_qsl(p.query))
            res.param_urls[u] = u
    for f in res.forms:
        if f["method"] == "get":
            names = [x["name"] for x in f["inputs"] if x["name"] and x["type"] not in ("submit", "button", "password", "file")
                     and not (x["type"] == "hidden" and re.search(r"(?i)token|csrf|nonce|xsrf|viewstate|authenticity", x["name"]))]   # hidden fields are attacker-controlled too
            if names:
                base = f["action_url"].split("#")[0].split("?")[0]          # action="#" means "this page": the fragment must not swallow the query
                res.params[base].update(names)
                res.form_defaults.setdefault(base, [(x["name"], x.get("value") or ("1" if x["type"] in ("text", "search", "number", "input", "") else x.get("value", ""))) for x in f["inputs"]
                                                    if x["name"] and x["type"] not in ("password", "file", "checkbox", "radio", "reset", "image")])
    return res


async def fetch_seed_pages(aud, client, res, seeds):
    """A seeded GET endpoint is also a start page: fetch it once and read its forms/links like any crawled page (forms are how stored-input and POST tests find their fields)."""
    n = 0
    for sd in seeds or []:
        if str(sd.get("method", "GET")).upper() != "GET" or sd.get("danger") or "source" in sd and UNSAFE_URL.search(str(sd.get("path", ""))):
            continue                                                 # an address read from the source code may be the log-out page: never opened just to look
        url = aud.base.rstrip("/") + re.sub(r"<[^>]+>|\{[^}]+\}", "1", str(sd.get("path", "")))
        try:
            r = await aud.get(url, client=client)
            if r is not None and re.search(r"json|xml|text/plain", r.headers.get("content-type", "")):
                res.texts.setdefault(url, r.text[:60_000])               # an API answer: read for error text and secrets, not for links
            if r is None or "html" not in r.headers.get("content-type", ""):
                continue
            p = parse_html(r.text[:600_000])
            res.pages.setdefault(url, {"status": r.status_code, "depth": 0, "ctype": r.headers.get("content-type", ""), "title": p.title, "size": len(r.content), "hash": ""})
            res.texts.setdefault(url, r.text[:600_000])
            have = {(f["action_url"], tuple(x["name"] for x in f["inputs"])) for f in res.forms if f.get("id") != "seed"}
            for f in p.forms:
                f["page"], f["action_url"] = url, normalise(urljoin(url, f["action"] or url))
                if (f["action_url"], tuple(x["name"] for x in f["inputs"])) in have:
                    continue
                res.forms.append(f)
                n += 1
        except Exception:
            continue
    return n


def apply_seeds(res: CrawlResult, base: str, seeds: list[dict]) -> int:
    """Operator-supplied endpoints (from an API description, Postman collection, HAR file, or the developers): {"method": "GET", "path": "/search", "params": ["q"]}.
    Pages that no link leads to cannot be found by crawling, so a tester feeds them in. They get exactly the same safe probes as crawled ones."""
    n = 0
    for sd in seeds or []:
        try:
            method = str(sd.get("method", "GET")).upper()
            path = re.sub(r"<[^>]+>|\{[^}]+\}", "1", str(sd["path"]))
            url = base.rstrip("/") + (path if path.startswith("/") else "/" + path)
            if sd.get("danger"):
                res.skipped["addresses that reset or wipe the application"] += 1
                continue
            allp = [p for p in (sd.get("params") or []) if p]
            dflt, choice = sd.get("defaults") or {}, sd.get("choices") or {}
            if "source" in sd and (UNSAFE_URL.search(path) or method == "DELETE"):       # read from the source code, not named by the operator: never probed, a delete address is kept for AEGIS' own records
                if method != "GET" and re.search(r"(?i)delete|remove", path) or method == "DELETE":
                    res.delete_calls.append((base.rstrip("/") + str(sd["path"]), method, allp))
                res.skipped["state-changing-looking addresses"] += 1
                if not re.search(r"(?i)delete|remove|destroy|logout|reset|install|wipe|purge", path) and method == "POST":
                    pass                                                     # shop steps (cart, order, pay) are used by the multi-step test
                else:
                    if method == "GET" and re.search(r"(?i)log-?out|sign-?out", path) and allp:
                        res.logout_params[url] = allp
                    continue
            params = [p for p in allp if not str(p).lower().startswith("x-")]
            hdrs = [p for p in allp if str(p).lower().startswith("x-")]
            if hdrs:
                res.header_seeds.setdefault(url, []).extend(hdrs)
            res.cookie_seeds.setdefault(url, []).extend(sd.get("cookies") or [])
            if sd.get("tags"):
                res.xml_tags[url] = list(sd["tags"])
        except Exception:
            continue
        if method == "GET":
            blanks = re.findall(r"<[^>]+>|\{[^}]+\}", str(sd["path"]))
            if len(blanks) == 1:
                res.path_templates.add(base.rstrip("/") + "/" + str(sd["path"]).lstrip("/").replace(blanks[0], "{}"))
            if params:
                res.params[url].update(params)
                res.form_defaults[url] = [(p, dflt.get(p) or (choice.get(p) or ["1"])[0]) for p in params]
                if choice:
                    res.choices[url] = {k: v for k, v in choice.items() if k in params}
            res.api_urls.add(url)
        elif method == "POST":
            known = {x["name"] for f in res.forms if f["method"] == "post" and f["action_url"].split("?")[0] == url for x in f["inputs"]}
            if params or sd.get("files"):
                kind = lambda p: "password" if re.search(r"(?i)passw", p) else "text"                       # noqa: E731
                if not (known and set(params) <= known):
                    res.forms.append({"method": "post", "action": url, "action_url": url, "page": base.rstrip("/") + "/", "id": "seed",
                                      "inputs": [{"name": p, "type": kind(p), "value": dflt.get(p, ""), "autocomplete": "", **({"options": choice[p]} if choice.get(p) else {})} for p in params]
                                      + [{"name": p, "type": "file", "value": "", "autocomplete": ""} for p in sd.get("files") or []]})
            if sd.get("raw") or not (params or sd.get("files")):
                res.post_endpoints.add(url)
        else:
            continue
        n += 1
    return n


# --------------------------------------------------------------- per-page analysis ---
def analyse(aud, res: CrawlResult, authenticated: bool = False) -> list[Finding]:
    """Passive checks over everything the crawl fetched. No extra requests."""
    from . import malware
    from .apiexpo import public_by_design
    from .web import SECRET_PATTERNS, redact
    out: list[Finding] = []
    seen: set[str] = set()
    tag = "Authenticated page: " if authenticated else ""

    def add(rule, **kw):
        if rule in seen:
            return
        seen.add(rule)
        kw.setdefault("asset", aud.host)
        kw.setdefault("source", "aegis-crawl")
        out.append(Finding(rule_id=rule, **kw))

    for url, text in res.texts.items():
        if not text or "html" not in res.pages.get(url, {}).get("ctype", "html"):
            pass
        path = urlparse(url).path or "/"
        for rx, label in ERROR_SIGNS:
            m = rx.search(text)
            if m:
                add(f"crawl:error:{label}:{path}", title=f"{tag}Verbose error output ({label})", category="info-disclosure", severity="medium",
                    url=url, evidence=text[max(0, m.start() - 40):m.end() + 60].replace("\n", " ")[:220], confidence="high", verification=CONF,
                    cwe=["CWE-209"], impact="Error text reveals code paths, database details or framework internals that help an attacker.",
                    remediation="Turn off debug/verbose errors in production and show a generic error page; log details server-side.")
                break
        ips = set(INTERNAL_IP.findall(text))
        if ips:
            add(f"crawl:internal-ip:{path}", title=f"{tag}Internal IP address disclosed in page", category="info-disclosure", severity="low", url=url,
                evidence=", ".join(sorted(ips)[:3]), confidence="high", verification=CONF, cwe=["CWE-200"],
                impact="Reveals the internal network layout.", remediation="Remove internal addresses from pages, headers and comments.")
        if re.search(r"(?i)<title>\s*Index of /", text):
            add(f"crawl:dirlist:{path}", title=f"{tag}Directory listing enabled", category="exposed-files", severity="medium", url=url,
                evidence="Page title is 'Index of /...'", confidence="high", verification=CONF, cwe=["CWE-548"],
                remediation="Disable directory indexing (Apache: Options -Indexes; nginx: autoindex off).")
        for c in res.pages.get(url, {}).get("comments", []):
            add(f"crawl:comment:{path}:{hashlib.sha1(c.encode(), usedforsecurity=False).hexdigest()[:6]}", title=f"{tag}Sensitive-looking HTML comment",
                category="info-disclosure", severity="low", url=url, evidence=redact(c, 30), confidence="low", verification=MANUAL, cwe=["CWE-615"],
                remediation="Strip developer comments from production HTML.")
        for f in malware.scan_page(text, url, aud.host):
            if f.rule_id not in seen:
                seen.add(f.rule_id)
                out.append(f)
        for name, (rx, sev) in SECRET_PATTERNS.items():
            if name.startswith(("Hard-coded", "JSON Web")):
                continue          # too noisy on rendered pages; scripts are checked separately
            for m in list(rx.finditer(text))[:1]:
                val = m.group(0)
                if public_by_design(val, text):
                    continue
                add(f"secret:{name}:{hashlib.sha1(val.encode(), usedforsecurity=False).hexdigest()[:8]}", title=f"{tag}Possible secret in page: {name}",
                    category="secrets-exposure", severity=sev, url=url, evidence=redact(val), confidence="medium", verification=LIKELY, cwe=["CWE-798"],
                    impact="Anything sent to the browser is visible to the user.", remediation="Revoke/rotate the secret and keep it server-side.")
    for f in res.forms:
        inputs, method = f["inputs"], f["method"]
        pw = [x for x in inputs if x["type"] == "password"]
        page, act = f["page"], f["action_url"]
        if aud.base.startswith("https") and act.startswith("http://"):
            add(f"crawl:form-http:{act}", title=f"{tag}Form submits to an insecure HTTP URL", category="frontend", severity="high", url=page,
                evidence=f"action={act}", confidence="high", verification=CONF, cwe=["CWE-319"], remediation="Post forms only to https:// URLs.")
        if pw and method == "get":
            add(f"crawl:pw-get:{act}", title=f"{tag}Password field in a form using GET", category="frontend", severity="high", url=page,
                evidence=f"form to {act} uses GET", confidence="high", verification=CONF, cwe=["CWE-598"],
                remediation="Use POST so passwords do not end up in URLs, logs and history.")
        if pw and not aud.base.startswith("https"):
            add("crawl:pw-over-http", title=f"{tag}Login/password form served over plain HTTP", category="tls", severity="high", url=page,
                evidence="password input on an http:// page", confidence="high", verification=CONF, cwe=["CWE-319"], remediation="Serve the whole site over HTTPS.")
        if pw and not any(x["autocomplete"] in ("off", "new-password", "current-password") for x in pw) and len(pw) == 1:
            pass          # autocomplete on login forms is a browser-feature trade-off; not reported
        if method == "post" and not re.search(r"(?i)csrf|_token|authenticity|xsrf|nonce|__requestverification", " ".join(x["name"] for x in inputs)):
            add(f"crawl:no-csrf:{act}", title=f"{tag}POST form without a visible anti-CSRF token", category="frontend", severity="low" if not authenticated else "medium",
                url=page, evidence=f"form -> {act} fields: {', '.join(x['name'] for x in inputs)[:100]}", confidence="low", verification=MANUAL, cwe=["CWE-352"],
                description="The token may be sent in a header or the site may rely on SameSite cookies; verify manually.",
                remediation="Add per-session anti-CSRF tokens to every state-changing form and set SameSite=Lax/Strict on session cookies.")
    for u in res.pages:
        if re.search(r"(?i)[?&](password|passwd|pwd|token|access_token|session|sessionid|sid|apikey|api_key|auth)=", u):
            add(f"crawl:secret-in-url:{urlparse(u).path}", title=f"{tag}Sensitive value in a URL query string", category="session-management", severity="medium", url=u.split("?")[0],
                evidence="parameter name: " + ", ".join(sorted({k for k, _ in parse_qsl(urlparse(u).query) if re.search(r'(?i)pass|token|sess|sid|key|auth', k)})),
                confidence="high", verification=CONF, cwe=["CWE-598"], impact="URLs are stored in browser history, proxy logs and Referer headers.",
                remediation="Send secrets in POST bodies or headers, never in the URL.")
    return out


async def scan_scripts(aud, client, res: CrawlResult, cap=40) -> list[Finding]:
    """Fetch same-scope scripts found anywhere in the crawl (beyond the home page ones) and look for secrets."""
    from .apiexpo import public_by_design
    from .web import SECRET_PATTERNS, redact
    out, n, seen = [], 0, set()
    for u in sorted(res.scripts):
        if n >= cap:
            break
        p = urlparse(u)
        if not p.hostname or not aud.g.host_allowed(p.hostname) or u in getattr(aud, "_seen_scripts", set()):
            continue
        n += 1
        aud._seen_scripts = getattr(aud, "_seen_scripts", set()) | {u}
        r = await aud.get(u, client=client)
        if not r or r.status_code != 200:
            continue
        body = r.text[:1_500_000]
        aud.js_texts.append(body)
        for name, (rx, sev) in SECRET_PATTERNS.items():
            for m in list(rx.finditer(body))[:1]:
                val = m.group(1) if name.startswith("Hard-coded") else m.group(0)
                if name.startswith("Hard-coded") and re.search(r"(?i)^(password|your|example|xxxx|changeme|\*+|<)", val):
                    continue
                if public_by_design(val, body):
                    continue
                rid = f"secret:{name}:{hashlib.sha1(val.encode(), usedforsecurity=False).hexdigest()[:8]}"
                if rid in seen:
                    continue
                seen.add(rid)
                out.append(Finding(title=f"Possible secret in client-side code: {name}", category="secrets-exposure", severity=sev, url=u, asset=aud.host,
                                   source="aegis-crawl", evidence=redact(val), confidence="medium", verification=LIKELY, cwe=["CWE-798"], rule_id=rid,
                                   impact="Anything shipped to the browser is public.", remediation="Revoke/rotate the secret and move the operation server-side."))
        for ep in set(re.findall(r"""["'](/(?:api|v\d|rest|graphql|admin)[A-Za-z0-9_\-/{}.]*)["']""", body)):
            aud.assets.append({"type": "endpoint", "value": urljoin(aud.base, ep), "source": "js-crawl"})
    return out
