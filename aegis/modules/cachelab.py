"""Shared caches: what they keep, for whom, and under which name (advanced profile).
Reading tests (always): contradicting or useless cache rules, error pages and session cookies that a cache hands to everybody.
Planting tests (only on a target marked disposable, with write tests approved, because they change what other visitors get): AEGIS plants a harmless random word under an address nobody uses and then
asks for that address as a stranger. Only the word coming back counts as proof. Request smuggling is tested here too, with one raw connection, and also on disposable targets only."""
from __future__ import annotations

import asyncio
import re
import secrets
import socket
import ssl
from urllib.parse import parse_qsl, urlencode, urlparse

from ..models import Finding
from ..models import Verification as V
from ..scope import ScopeError
from . import auth, crawler

MAX_PAGES = 10
FOLDERS = ("/static", "/assets", "/public", "/js")
SPEAKING = ("name", "q", "search", "lang", "title", "message", "utm_content")


def hit(r) -> bool:
    h = r.headers
    return bool(re.search(r"(?i)\bhit\b|stale", " ".join(h.get(k, "") for k in ("x-cache", "cf-cache-status", "x-cache-status", "x-varnish-cache", "x-proxy-cache", "cache-status")))) or h.get("age", "0").strip() not in ("", "0")


def word() -> str:
    return "aeg" + secrets.token_hex(5)


def directives(value: str) -> dict:
    return {k.strip().lower(): v.strip(' "') for k, _, v in (x.partition("=") for x in value.split(",")) if k.strip()}


class CacheLab:
    def __init__(self, aud):
        cfg = aud.auth_cfg
        self.aud, self.base, self.out, self.rules, self.n = aud, aud.base, [], set(), 0
        self.disposable = bool(cfg and cfg.write_approved and (cfg.manifest or {}).get("disposable") is True)
        self.verify = not (cfg and cfg.allow_invalid_tls)

    async def ask(self, url, **kw):
        """Every question is asked by a new visitor without cookies."""
        self.n += 1
        async with auth._new_client(verify=self.verify) as c:
            try:
                return await self.aud.get(url, client=c, max_redirects=0, **kw)
            except ScopeError:
                return None

    def add(self, rule, title, sev, url, ev, impact, fix, cwe, ver=V.CONFIRMED.value):
        if rule not in self.rules:
            self.rules.add(rule)
            self.out.append(Finding(title=title, category="access-control", severity=sev, asset=self.aud.host, source="aegis-cache", url=url, rule_id=rule, confidence="high", verification=ver, cwe=cwe, evidence=ev, impact=impact, remediation=fix))

    def pages(self) -> list[str]:
        res, seen = self.aud.crawl_res, {}
        for u in [self.base + "/"] + (list(res.pages) + sorted(res.api_urls) if res else []):
            u = u.split("#")[0]
            p = urlparse(u)
            if f"{p.scheme}://{p.netloc}" == self.base and not crawler.UNSAFE_URL.search(u):
                seen.setdefault(p.path or "/", u)
        return list(seen.values())

    def asked(self) -> list[tuple[str, list[str]]]:
        """Addresses that take values: (address without values, names)."""
        res, seen = self.aud.crawl_res, {}
        for f in res.forms if res else []:
            if f["method"] == "get":
                seen.setdefault(f["action_url"].split("?")[0], []).extend(x["name"] for x in f["inputs"] if x["name"])
        for u, names in (res.params if res else {}).items():
            seen.setdefault(u.split("?")[0], []).extend(sorted(names))
        for u in (list(res.pages) + sorted(res.api_urls)) if res else []:
            if "?" in u:
                seen.setdefault(u.split("?")[0], []).extend(k for k, _ in parse_qsl(urlparse(u).query, keep_blank_values=True))
        return [(u, list(dict.fromkeys(n))) for u, n in seen.items() if u.startswith(self.base) and not crawler.UNSAFE_URL.search(u)]

    # ---------------------------------------------------------------- reading tests
    async def reading(self):
        for u in self.pages()[:MAX_PAGES * 2]:
            a = await self.ask(u)
            if a is None:
                continue
            path, cc = urlparse(u).path or "/", directives(a.headers.get("cache-control", ""))
            clash = [x for x, bad in (("no-store with max-age", "no-store" in cc and cc.get("max-age", "0").isdigit() and int(cc.get("max-age", "0")) > 0), ("no-store with public", "no-store" in cc and "public" in cc), ("public with private", "public" in cc and "private" in cc)) if bad]
            if clash:
                self.add(f"cache:conflict:{path}", f"{path}: contradicting cache rules", "low", u, f"Cache-Control says: {', '.join(clash)}.", "Caches settle the contradiction in different ways, so private data may be kept.", "Send one clear rule: 'no-store' for private pages, or 'public, max-age=...' for public ones.", ["CWE-525"])
            b = await self.ask(u)
            if b is None:
                continue
            if a.status_code >= 500 and b.status_code == a.status_code and hit(b) and "cache-control" not in a.headers and "expires" not in a.headers:
                self.add(f"cache:error-kept:{path}", f"{path}: a shared cache keeps a server error and shows it to everybody", "medium", u, f"The address answers HTTP {a.status_code} without permission to cache it; the second visitor got the copy from the cache.",
                         "One short failure keeps the page broken for all visitors.", "Let the cache keep only the answers that the HTTP standard allows (never 500, 502 or 503), or send 'Cache-Control: no-store' with errors.", ["CWE-524"])
            same = {k for k, v in _cookies(a).items() if len(v) >= 8 and _cookies(b).get(k) == v}
            if same and (hit(b) or hit(a)):
                self.add(f"cache:shared-session:{path}", f"{path}: a shared cache gives several visitors the same session cookie", "critical", u, f"Two separate new visitors received the same value for {', '.join(sorted(same))}, and the answer came from a cache. The value is not stored.",
                         "Visitors end up in each other's session, with that person's data and rights.", "Send 'Cache-Control: private, no-store' on every page that sets a cookie or shows personal data, and let the cache refuse answers with Set-Cookie.", ["CWE-524", "CWE-525"])
            ea, eb = a.headers.get("etag"), b.headers.get("etag")
            if ea and eb and ea != eb and a.content == b.content and a.status_code == 200:
                c = await self.ask(u, headers={"If-None-Match": eb})
                if c is not None and c.status_code == 200 and c.content == a.content:
                    self.add(f"cache:validator:{path}", f"{path}: the version mark (ETag) changes although the page does not", "low", u, "Two identical answers carried different ETags, and a question with the newest ETag was answered in full instead of with 304.",
                             "Every visit is served in full, which makes the site slower and easier to overload.", "Compute the ETag from the content and answer 304 when it still fits.", ["CWE-400"])
            swr = [k for k in ("stale-while-revalidate", "stale-if-error") if k in cc]
            if swr and cc.get("max-age", "").isdigit() and int(cc["max-age"]) <= 4 and cc[swr[0]].isdigit() and int(cc[swr[0]]) >= 3 and (hit(b) or b.content == a.content):
                await asyncio.sleep(int(cc["max-age"]) + 1.2)
                c = await self.ask(u)
                if c is not None and c.status_code == 200 and not hit(c) and c.content != b.content and ("x-cache" in c.headers or "age" in c.headers):
                    self.add(f"cache:stale-ignored:{path}", f"{path}: the cache promises to bridge failures ({swr[0]}) but does not", "low", u, f"Shortly after max-age the cache fetched a new copy while the visitor waited, although {swr[0]} allows the old one.",
                             "The site has no buffer when the server behind the cache is slow or down.", "Switch the feature on in the cache, or remove the promise from Cache-Control.", ["CWE-684"])

    # ---------------------------------------------------------------- planting tests
    async def first_answer(self, seeds):
        """Runs before everything else: a cache keeps the FIRST answer, so only an address nobody has asked for yet can show whom that answer was meant for."""
        acct = next((x for x in self.aud.auth_cfg.accounts if x.bearer), None)
        for sd in [s for s in seeds or [] if str(s.get("method", "GET")).upper() == "GET"][:MAX_PAGES]:
            p = str(sd.get("path", ""))
            if len(p) < 2 or re.search(r"[<{]", p) or crawler.UNSAFE_URL.search(p):
                continue
            ck, tk, u = word(), word(), self.base + "/" + p.lstrip("/")
            tok = acct.bearer if acct else tk
            r = await self.ask(u, headers={"Cookie": "; ".join(f"{n}={ck}" for n in ("session", "user", "username", "lang")), "Authorization": f"Bearer {tok}"})
            if r is None or not (ck in r.text or tok in r.text):
                continue
            s = await self.ask(u)
            if s is None:
                continue
            if ck in s.text:
                self.add(f"cache:vary:{p}", f"{p}: a page made for one visitor's cookie is given to everybody", "high", u, "The first visitor's cookie held a random word; the next visitor, without any cookie, got the page with that word.",
                         "Personal pages of one visitor are shown to others.", "Send 'Vary: Cookie' or, better, 'Cache-Control: private, no-store' on pages that depend on the visitor.", ["CWE-524"])
            elif tok in s.text:
                self.add(f"cache:deception:{p}", f"{p}: a shared cache keeps the signed-in user's answer and gives it to strangers", "high", u, "The first request carried a login token; the next visitor, without a token, received the same answer, which contains a value taken from that token. The content is not stored.",
                         "Private data of the first caller leaks to everybody who asks later.", "Make the Authorization header part of the cache key, or send 'Cache-Control: no-store' on private answers.", ["CWE-524", "CWE-525"])

    async def broken_for_all(self):
        """Can one strange request make a page unusable for everybody (cache-poisoned denial of service)?"""
        spots = [(f"{self.base}/{word()}", []), (self.base + "/", [])] + [(u, n) for u, n in self.asked()][:4] + [(u.split("?")[0], []) for u in self.pages()[1:4]]
        for u, names in spots:
            path = urlparse(u).path if not re.fullmatch(r"/aeg[0-9a-f]{10}", urlparse(u).path) else "*"
            for kind, how, kw, tail in (("header-size", "a 10,000-letter header", {"headers": {"X-Aegis-Pad": "A" * 10000}}, ""), ("method", "an 'X-HTTP-Method-Override: DELETE' header", {"headers": {"X-HTTP-Method-Override": "DELETE", "X-Method-Override": "DELETE", "X-HTTP-Method": "DELETE"}}, ""),
                                        ("character", "a zero byte in a value", {}, "?" + "&".join(f"{n}=a%00b" for n in (names or ["name", "q"])[:4]))):
                if any(r.startswith(f"cache:broken-for-all:{kind}") for r in self.rules):
                    continue
                spot = f"{self.base}/{word()}" if path == "*" else u
                if path != "*":                                              # the page itself must work before
                    ok = await self.ask(spot + (f"?aegcb={word()}" if kind != "character" else ""))
                    if ok is None or ok.status_code >= 400:
                        continue
                bad = await self.ask(spot + tail, **kw)
                if bad is None or bad.status_code < 400:
                    continue
                after = await self.ask(spot)
                control = await self.ask(f"{self.base}/{word()}" if path == "*" else f"{spot}?aegcb={word()}")
                if after is not None and after.status_code == bad.status_code and after.text == bad.text and control is not None and (control.status_code < 400 or hit(after) and control.status_code != bad.status_code):
                    self.add(f"cache:broken-for-all:{kind}:{path}", "One strange request makes a page fail for everybody (the cache keeps the error)", "high", spot, f"A request with {how} was answered with HTTP {bad.status_code}. The next ordinary visitor of the same address got that error too.",
                             "An attacker can switch off pages for all visitors with one request each.", "Never cache error answers caused by a request (400, 405, 413, 431), use the same header limits in the cache and behind it, and ignore method-override headers.", ["CWE-444", "CWE-400"])

    async def planted(self):
        for u, names in self.asked()[:8]:
            path = urlparse(u).path
            for n in list(dict.fromkeys(names + list(SPEAKING)))[:10]:
                mk, cb = word(), word()
                r = await self.ask(f"{u}?{n}={cb}", content=urlencode({n: mk}), headers={"Content-Type": "application/x-www-form-urlencoded"})
                if r is not None and mk in r.text:
                    s = await self.ask(f"{u}?{n}={cb}")
                    if s is not None and mk in s.text:
                        self.add(f"cache:poisoning:body:{path}", f"{path}: the body of a GET request changes the page that everybody gets", "high", u, f"A GET request with '{n}=<random word>' in its body was cached; the next visitor, without a body, got the word.",
                                 "An attacker can plant text or scripts in a page served to all visitors.", "Ignore the body of GET requests in the application, or let the cache refuse them.", ["CWE-349", "CWE-444"])
            known = names or ["id"]
            for hidden in [x for x in dict.fromkeys(list(SPEAKING) + names)][:9]:
                k = next((x for x in known if x != hidden), "id")
                mk, cb = word(), secrets.randbelow(10 ** 9)
                for sep in (";", f"&utm_content=x;{k}={cb};"):
                    r = await self.ask(f"{u}?{k}={cb}{sep}{hidden}={mk}")
                    if r is None or mk not in r.text:
                        break
                    s = await self.ask(f"{u}?{k}={cb}")
                    if s is not None and mk in s.text:
                        self.add(f"cache:poisoning:hidden-value:{path}", f"{path}: a value hidden behind ';' changes the page that everybody gets", "high", u, f"'{hidden}=<random word>' behind a semicolon reached the application but not the cache's name for the page: the next visitor of the plain address got the word.",
                                 "An attacker can plant text or scripts in a page served to all visitors.", "Let the cache and the application split values in the same way, and use the whole query as part of the cache key.", ["CWE-349", "CWE-444"])
                        break

    async def crossed_names(self):
        """Two parts read one address differently: the answer for address A is stored under the name of address B."""
        seen = {"/" + urlparse(u).path.split("/")[1] for u in self.pages() if urlparse(u).path.count("/") > 1}
        for shape in ["/{b}%23{m}", "/{b}%3f{m}", "/x%5C..%5C{b}%23{m}"] + [f"{d}/{x}" for d in dict.fromkeys(list(FOLDERS) + sorted(seen)[:6]) for x in ("..%5C{b}%23{m}", "{m}.js/../../{b}", "..%2f{b}%23{m}")]:
            b, m, never = word(), word(), word()
            if "/../" in shape:                                             # an ordinary client tidies such an address before sending it
                sent = (await self.raw(f"GET {shape.format(b=b, m=m)} HTTP/1.1\r\nHost: {urlparse(self.base).netloc}\r\nConnection: close\r\n\r\n".encode())).decode(errors="replace")
            else:
                r = await self.ask(self.base + shape.format(b=b, m=m))
                sent = "" if r is None else r.text
            if m not in sent:
                continue
            s, plain = await self.ask(f"{self.base}/{b}"), await self.ask(f"{self.base}/{never}")
            if s is None or plain is None or m not in s.text or m in plain.text:
                continue
            self.add("cache:poisoning:address", "The cache and the server read one address differently, so any page can be replaced for everybody", "high", self.base + "/" + b, f"After a request for {shape.format(b='A', m='<word>')}, the untouched address /A returned that answer, including the random word.",
                     "An attacker chooses which page shows which content, for all visitors.", "Use the address exactly as the application sees it as the cache key, and refuse addresses with '\\', '..' or an encoded '#' or '?'.", ["CWE-349", "CWE-436"])
            return

    async def endless_names(self):
        for u, names in self.asked()[:4]:
            if not names:
                continue
            one = word()
            r = [await self.ask(f"{u}?{names[0]}={w}") for w in (one, one)]
            if None in r or not hit(r[1]) or hit(r[0]):
                continue
            vals = [word() for _ in range(30)]
            fresh = [await self.ask(f"{u}?{names[0]}={w}") for w in vals]
            kept = [await self.ask(f"{u}?{names[0]}={w}") for w in vals[:5]]
            if all(x is not None and x.status_code == 200 and not hit(x) for x in fresh) and all(x is not None and hit(x) for x in kept):
                self.add(f"cache:endless:{urlparse(u).path}", f"{urlparse(u).path}: every made-up value gets its own place in the cache", "low", u, "30 random values each caused a new entry and a new request to the server behind the cache, and all entries tried again were still kept.",
                         "Somebody can fill the cache with rubbish and send every request through to the server.", "Limit the number of entries per page, cache only values that exist, and add a rate limit.", ["CWE-400", "CWE-770"], V.LIKELY.value)
                return

    # ---------------------------------------------------------------- request smuggling
    async def raw(self, data: bytes, wait=1.5) -> bytes:
        p = urlparse(self.base)
        self.aud.g.check_url(self.base + "/", "raw request")
        await self.aud.g.throttle()
        self.n += 1

        def talk():
            got = b""
            try:
                with socket.create_connection((p.hostname, p.port or (443 if p.scheme == "https" else 80)), timeout=5) as s:
                    if p.scheme == "https":
                        c = ssl.create_default_context()
                        if not self.verify:
                            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
                        s = c.wrap_socket(s, server_hostname=p.hostname)
                    s.sendall(data)
                    s.settimeout(wait)
                    while len(got) < 200_000 and (b := s.recv(65536)):
                        got += b
            except OSError:
                pass
            return got
        return await asyncio.to_thread(talk)

    async def smuggling(self):
        host, m = urlparse(self.base).netloc, word()
        tail = f"GET /{m} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        got = await self.raw(f"POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n{tail}".encode())
        plain = await self.raw(f"POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
        first = got.split(b"\r\n", 1)[0]
        if len(re.findall(rb"HTTP/1\.[01] \d{3} ", got)) >= 2 and not re.search(rb" (400|411|501) ", first) and plain.startswith(b"HTTP/"):
            self.add("smuggling:both-lengths", "Server accepts a request that states its length in two contradicting ways", "low", self.base + "/", "One request carried both Content-Length and Transfer-Encoding. The server did not refuse it, and answered the text behind it as a second request. Many healthy servers do this; it matters only when a proxy in front reads the other length.",
                     "Behind a proxy that believes the other length, an attacker can slip hidden requests past it (request smuggling).", "Refuse requests that carry both headers with HTTP 400 (RFC 9112), and update the proxy and the web server.", ["CWE-444"], V.NEEDS_MANUAL.value)
        # proof through a front server: a hidden request that never ends is completed by the next visitor's request
        shown = {}
        for u in [self.base + "/" + word()] + [f"{u}?{n[0]}=aegis.example" for u, n in self.asked()[:4] if n] + self.pages()[:4]:
            r = await self.ask(u)
            if r is not None:
                shown[u] = (r.status_code, r.headers.get("location", ""), r.text[:200])
        usual = shown.get(next(iter(shown), ""), None)
        odd = next((u for u, v in shown.items() if usual and v[:2] != usual[:2]), "")
        if not odd or usual is None:
            return
        p = urlparse(odd)
        hidden = f"0\r\n\r\nGET {p.path or '/'}{'?' + p.query if p.query else ''} HTTP/1.1\r\nX-Ignore: x"
        for _ in range(2):
            await self.raw(f"POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(hidden)}\r\nTransfer-Encoding: chunked\r\n\r\n{hidden}".encode(), 0.6)
            victim = await self.ask(f"{self.base}/{word()}")
            if victim is not None and (victim.status_code, victim.headers.get("location", "")) == shown[odd][:2]:
                again = await self.ask(f"{self.base}/{word()}")
                if again is not None and (again.status_code, again.headers.get("location", "")) == usual[:2]:
                    self.add("smuggling:proved", "A hidden request changes the answer of the next visitor (request smuggling)", "critical", self.base + "/", f"AEGIS hid a request for {p.path} inside another one. The next visitor, who asked for a different address, got the answer for {p.path}; the visitor after that got the normal answer.",
                             "An attacker can give visitors wrong pages, fill the cache with them, and read or steer other people's requests.", "Let the front server and the server behind it refuse requests with both Content-Length and Transfer-Encoding, use HTTP/2 between them, and update both.", ["CWE-444"])
                    return


def _cookies(r) -> dict:
    return {k.strip(): v.split(";")[0] for k, _, v in (c.partition("=") for c in r.headers.get_list("set-cookie"))}


async def first(aud, seeds) -> tuple[list[Finding], str]:
    lab = CacheLab(aud)
    await lab.first_answer(seeds)
    return lab.out, f"{lab.n} requests"


async def run(aud) -> tuple[list[Finding], str]:
    aud.g.require_profile("advanced")
    lab, notes = CacheLab(aud), []
    tests = [("reading", lab.reading)] + ([("endless names", lab.endless_names), ("planted words", lab.planted), ("crossed names", lab.crossed_names), ("request smuggling", lab.smuggling), ("errors kept for all", lab.broken_for_all)] if lab.disposable else [])
    for name, fn in tests:
        try:
            await fn()
        except Exception as x:  # noqa: BLE001 - shown to the reader
            notes.append(f"{name}: FAILED ({type(x).__name__}: {str(x)[:80]}), not assessed")
    return lab.out, "; ".join(notes + [f"{lab.n} requests"] + ([] if lab.disposable else ["planting tests and request smuggling NOT run (they need a disposable target and approved write tests)"]))
