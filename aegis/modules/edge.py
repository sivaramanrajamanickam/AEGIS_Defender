"""Mistakes between a proxy or cache and the application behind it (advanced profile).
 1. blocked pages that open when the address is written differently, or when the visitor claims to come from the server itself
 2. a private page that a shared cache keeps and hands to a stranger (web cache deception)
 3. a request header that ends up in the cached page of everybody else (web cache poisoning; only on disposable targets, because it changes a shared cache)
 4. the Host header used to build links, for example in password-reset mails"""
from __future__ import annotations

import re
import secrets
from urllib.parse import urlparse

from ..scope import ScopeError
from . import access, auth, crawler
from ..models import Finding
from ..models import Verification as V

GUESS = ("/admin", "/internal", "/internal/admin", "/private", "/management", "/console")

INSIDE = re.compile(r"(?i)/(intern|admin|private|manage|metrics|status|debug|actuator|local)")


class Edge:
    def __init__(self, aud):
        self.aud, self.out, self.n, self.rules = aud, [], 0, set()

    async def req(self, client, url, method="GET", **kw):
        self.n += 1
        try:
            return await self.aud.get(url, method=method, client=client, max_redirects=0, **kw)
        except ScopeError:
            return None

    def add(self, rule, title, sev, url, ev, impact, fix, cwe, ver=V.CONFIRMED.value):
        if rule not in self.rules:
            self.rules.add(rule)
            self.out.append(Finding(title=title, category="access-control", severity=sev, asset=self.aud.host, source="aegis-edge", url=url, rule_id=rule, confidence="high", verification=ver, cwe=cwe,
                                    evidence=ev, impact=impact, remediation=fix))

    def anon(self):
        return auth._new_client(verify=not (self.aud.auth_cfg and self.aud.auth_cfg.allow_invalid_tls))

    async def blocked(self):
        a, base = self.aud, self.aud.base
        known = [u for u, i in (a.crawl_res.pages if a.crawl_res else {}).items() if i.get("status") in (401, 403)] + sorted(a.crawl_res.api_urls if a.crawl_res else [])
        known += [u for u in (a.crawl_res.pages if a.crawl_res else {}) if INSIDE.search(urlparse(u).path)][:6]
        async with self.anon() as cl:
            rnd = await self.req(cl, f"{base}/aeg{secrets.token_hex(5)}")
            home = await self.req(cl, base + "/")
            same = lambda r: any(o is not None and auth._similar(o.text, r.text) for o in (rnd, home))      # noqa: E731
            for u in list(dict.fromkeys([k.split("?")[0] for k in known] + [base + g for g in GUESS]))[:20]:
                p = urlparse(u).path
                r = await self.req(cl, u)
                if self.aud.host in ("127.0.0.1", "localhost", "::1") and access._body_ok(r) and INSIDE.search(p):
                    for h in ("X-Forwarded-For", "X-Real-IP"):         # AEGIS runs on the same machine and is let in anyway: does a claimed outside address get refused?
                        r2 = await self.req(cl, u, headers={h: "203.0.113.7"})
                        again = await self.req(cl, u)
                        if r2 is not None and r2.status_code in (401, 403) and access._body_ok(again):
                            self.add(f"access:ip-spoof:{p}", f"{p}: the 'only from this server' rule believes a header that any visitor can write", "high", u,
                                     f"Without the header the page opened for AEGIS, which runs on the same machine. With '{h}: 203.0.113.7' it was refused (HTTP {r2.status_code}). So the rule reads the header, and an outsider can write 127.0.0.1 there.",
                                     "Outsiders can open pages meant for internal use only.", "Decide on the real connection address. Accept forwarding headers only from your own proxy, and let the proxy overwrite them.", ["CWE-290", "CWE-348"])
                            break
                if r is None or r.status_code not in (401, 403) or len(p) < 2:
                    continue
                for h in ("X-Forwarded-For", "X-Real-IP", "Client-IP", "True-Client-IP"):
                    r2 = await self.req(cl, u, headers={h: "127.0.0.1"})
                    if access._body_ok(r2) and not same(r2):
                        self.add(f"access:ip-spoof:{p}", f"{p}: the 'only from this server' rule can be cheated with a header", "high", u,
                                 f"Without the header the page is refused (HTTP {r.status_code}). With '{h}: 127.0.0.1' it opened (HTTP 200).", "Outsiders can open pages meant for internal use only.",
                                 "Decide on the real connection address. Accept forwarding headers only from your own proxy, and let the proxy overwrite them.", ["CWE-290", "CWE-348"])
                        break
                last = p.strip("/").split("/")[-1]
                for v in (p.upper(), "/" + p, p + "/", p + "/.", p + "%2f", "/." + p, p + "%2f..%2f" + last, p + ";", "/x/.." + p, "/%2e" + p):
                    if v == p:
                        continue
                    r2 = await self.req(cl, base + v)
                    if access._body_ok(r2) and same(r2) and v in ("/" + p, "/." + p, "/%2e" + p) and access._body_ok(rnd) and auth._similar(rnd.text, r2.text):       # the same address by every reading, no longer refused, but every address here shows one and the same page
                        self.add(f"access:path-bypass:{p}", f"{p}: the block disappears when the address is written differently", "medium", base + v,
                                 f"{p} is refused (HTTP {r.status_code}) but {v}, which means the same, is not. This server shows the same content for every address, so AEGIS cannot tell whether that is the protected page.", "If it is the protected page, the block protects one spelling only.",
                                 "Check permissions inside the application, and let the proxy clean up (decode, normalise) the path before it applies rules.", ["CWE-22", "CWE-178", "CWE-863"], V.NEEDS_MANUAL.value)
                        break
                    if access._body_ok(r2) and not same(r2):
                        self.add(f"access:path-bypass:{p}", f"{p}: the block can be avoided by writing the address differently", "high", base + v,
                                 f"{p} is refused (HTTP {r.status_code}) but {v} opened (HTTP 200) without login.", "The access rule protects one spelling of the address, not the page itself.",
                                 "Check permissions inside the application, and let the proxy clean up (decode, normalise) the path before it applies rules.", ["CWE-22", "CWE-178", "CWE-863"])
                        break

    async def deception(self):
        for label, (s, res) in self.aud._auth.items():
            pages = [u for u, i in res.pages.items() if i.get("status") == 200] + sorted(res.api_urls)
            done = 0
            for u in dict.fromkeys(x.split("?")[0].rstrip("/") for x in pages):
                if done >= 4 or urlparse(u).path in ("", "/") or crawler.UNSAFE_URL.search(u) or crawler.STATIC_EXT.search(u):
                    continue
                r = await self.req(s.client, u)
                if not access._body_ok(r):
                    continue
                async with self.anon() as cl:
                    pub = await self.req(cl, u)
                    if pub is not None and pub.status_code == 200 and auth._similar(pub.text, r.text):
                        continue                                      # everybody sees the same: nothing private here
                    done += 1
                    path = urlparse(u).path
                    rest = path.lstrip("/")
                    for shape in ("{p}/{t}.{x}", "{p}.{x}", "{p};{t}.{x}", "{p}%0a{t}.{x}", "{p}%00{t}.{x}", "{p}${t}.{x}", "/static/{t}/..%2f..%2f{r}", "/assets/{t}/..%2f..%2f{r}", "/static/..%2f{r}", "/static/..%252f{r}", "/static/{t}/../../{r}"):
                        v, other = (shape.format(p=path, r=rest, t="aeg" + secrets.token_hex(3), x=x) for x in ("css", "js"))
                        mine = await self.req(s.client, self.aud.base + v)      # the signed-in test account first, on an address nobody has used
                        if not access._body_ok(mine) or not auth._similar(mine.text, r.text):
                            continue
                        theirs = await self.req(cl, self.aud.base + v)
                        if not access._body_ok(theirs) or theirs.text != mine.text:
                            continue
                        fresh = await self.req(cl, self.aud.base + other) if other != v else pub
                        if fresh is not None and fresh.status_code == 200 and fresh.text == mine.text:
                            continue                                  # strangers get this answer without any cache as well
                        self.add(f"cache:deception:{path}", f"{path}: a shared cache keeps the private page and gives it to strangers", "high", self.aud.base + v,
                                 f"After '{label}' opened {v}, the same address returned {label}'s private page to a visitor without login. A similar address that '{label}' had not opened did not. The content is not stored.",
                                 "Someone who gets a signed-in user to click a prepared link can read that user's private page afterwards.",
                                 "Send 'Cache-Control: no-store' on private pages, cache by content type instead of by file ending, and answer unknown endings with 404.", ["CWE-525", "CWE-524"])
                        break

    async def host(self, writes: bool):
        a, mk = self.aud, f"aeg{secrets.token_hex(4)}.example"
        res = a.crawl_res
        posts = [f for f in (res.forms if res else []) if f["method"] == "post" and re.search(r"(?i)reset|forgot|recover", f["action_url"])][:2]
        async with self.anon() as cl:
            for u, data in [(a.base + "/", None)] + ([(f["action_url"], {x["name"]: "aegis@bench.test" for x in f["inputs"] if x["name"]}) for f in posts] if writes else []):
                kw = {"method": "POST", "data": data} if data is not None else {}
                for h in ("Host", "X-Forwarded-Host"):
                    r = await self.req(cl, u + ("" if data is not None else f"?aegcb={secrets.token_hex(4)}"), headers={h: mk}, **kw)
                    if r is not None and r.status_code < 500 and re.search(r"(?i)https?://" + re.escape(mk), r.text[:400_000] + " " + r.headers.get("location", "")):
                        reset = data is not None
                        self.add(f"host:reflected:{urlparse(u).path}", f"{'Password-reset link' if reset else 'Links on the page'} built from the visitor's {h} header", "high" if reset else "medium", u,
                                 f"AEGIS sent '{h}: {mk}' and the answer contained a link to that name.", "An attacker can make the site send people links that lead to the attacker's server.",
                                 "Take the site's own address from configuration, never from the request.", ["CWE-644", "CWE-640"], V.CONFIRMED.value if reset else V.LIKELY.value)
                        break
            if not writes or not res:
                return
            for u in list(dict.fromkeys([a.base + "/"] + [p for p, i in res.pages.items() if i.get("status") == 200]))[:5] + [f"{a.base}/aeg{secrets.token_hex(4)}"]:       # the last one is an address nobody uses, for caches that look only at the path
                for h in ("X-Forwarded-Host", "X-Host", "X-Forwarded-Server"):
                    url = f"{a.base}/aeg{secrets.token_hex(5)}" if "/aeg" in u else u.split("?")[0] + f"?aegcb={secrets.token_hex(5)}"         # a private cache entry of our own, so real visitors never see it
                    r = await self.req(cl, url, headers={h: mk})
                    if r is None or mk not in r.text:
                        continue
                    r2 = await self.req(cl, url)
                    if r2 is not None and mk in r2.text:
                        self.add("cache:poisoning:" + ("*" if "/aeg" in u else urlparse(u).path), f"One visitor's {h} header changes the page that everybody gets (web cache poisoning)", "high", u,
                                 f"A request with '{h}: {mk}' was cached: the next request, without that header, still contained the name.", "An attacker can plant links or scripts in a page served to all visitors.",
                                 "Do not build pages from forwarding headers, or make them part of the cache key.", ["CWE-349", "CWE-444"])
                        break

    async def alias(self):
        """nginx 'location /files' with 'alias /data/files/' (one slash missing) serves the folder ABOVE as /files../ - nginx itself says so by sending a visitor from /files.. to /files../"""
        res, base, seen = self.aud.crawl_res, self.aud.base, set()
        if not res:
            return
        async with self.anon() as cl:
            for u in sorted(set(res.pages) | set(res.scripts) | set(res.api_urls)):
                p = urlparse(u)
                top = p.path.split("/")[1] if p.path.count("/") > 1 else ""
                if not top or top in seen or p.netloc != urlparse(base).netloc or len(seen) >= 10 or not re.fullmatch(r"[\w-]+", top):
                    continue
                seen.add(top)
                r = await self.req(cl, f"{base}/{top}..")
                if r is None or r.status_code != 301 or not r.headers.get("location", "").endswith(f"/{top}../"):
                    continue
                r2 = await self.req(cl, f"{base}/{top}.{secrets.token_hex(3)}")
                if r2 is not None and r2.status_code == 404:
                    self.add(f"probe:traversal:nginx-alias:/{top}", f"/{top}../ opens the folder above the public one (nginx alias mistake)", "high", f"{base}/{top}../",
                             f"The server treats /{top}.. as a real folder and sends the visitor on to /{top}../; a made-up name next to it is refused. AEGIS opened no file there.", "Files next to the public folder (source code, settings, backups) can be downloaded.",
                             f"In nginx write 'location /{top}/ {{ alias .../; }}' with a slash at the end of both.", ["CWE-22"])

    async def versions(self):
        """The API description names one version; do older or internal copies of the same address still answer?"""
        base = self.aud.base
        async with self.anon() as cl:
            r = await self.req(cl, base + "/openapi.json")
            try:
                paths = [p for p in (r.json().get("paths") or {})] if r is not None and r.status_code == 200 else []
            except (ValueError, AttributeError):
                return
            for p in [x for x in paths if "{" not in x and re.match(r"/(api/)?v\d+/", x)][:3]:
                pre, ver, rest = re.match(r"(/(?:api/)?)(v\d+)(/.*)", p).groups()
                junk = await self.req(cl, f"{base}{pre}aeg{secrets.token_hex(3)}{rest}")
                if access._body_ok(junk):
                    continue                                          # every address answers here
                n = int(ver[1:])
                live = []
                for v in [f"v{i}" for i in (*range(max(0, n - 3), n), n + 1)] + ["beta", "internal", "staging", "test", "dev", "legacy"]:
                    if any(x.startswith(f"{pre}{v}/") for x in paths):
                        continue
                    if access._body_ok(await self.req(cl, f"{base}{pre}{v}{rest}")):
                        live.append(v)
                if live:
                    self.add(f"api:undeclared:{pre}{rest.strip('/')}", f"Old or internal API versions still answer: {', '.join(live)}", "medium", f"{base}{pre}{live[0]}{rest}",
                             f"The API description lists only {p}. The same address also answers under: {', '.join(live)}; a made-up version name does not.", "Forgotten versions usually miss the newest security fixes.",
                             "Switch off versions that are no longer supported, and keep internal ones off the public network.", ["CWE-1059"], V.LIKELY.value)


async def run(aud) -> tuple[list[Finding], str]:
    aud.g.require_profile("advanced")
    cfg = aud.auth_cfg
    writes = bool(cfg and cfg.write_approved and (cfg.manifest or {}).get("disposable") is True)
    e, notes = Edge(aud), []
    for name, co in (("blocked pages", e.blocked), ("API versions", e.versions), ("nginx alias", e.alias), ("cache deception", e.deception), ("host header", lambda: e.host(writes))):
        try:
            await co()
        except Exception as x:  # noqa: BLE001 - shown to the reader
            notes.append(f"{name}: FAILED ({type(x).__name__}: {str(x)[:80]}), not assessed")
    return e.out, "; ".join(notes + [f"{e.n} requests"] + ([] if writes else ["cache poisoning and reset forms NOT tested (needs a disposable target)"]))
