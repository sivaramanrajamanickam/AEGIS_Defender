"""Runtime XSS verification in a real browser (advanced profile only).

For crawled pages AEGIS loads the page with a harmless marker payload in (a) the URL fragment and (b) each query parameter and checks
whether the payload RAN (it sets a flag in AEGIS's own browser; nothing is sent to the site beyond the GET request itself).
  fragment-only trigger  -> DOM-based XSS (the server never sees the fragment)
  parameter trigger      -> reflected XSS, or DOM-based if the raw server response does not contain the payload
Every browser request is checked against the scope guard; writes are blocked."""
from __future__ import annotations

import asyncio
import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from ..models import Finding, Verification as V
from . import crawler, jscrawl

PAYLOAD = '"><img src=x onerror="window.__aegis_xss=1">'
PAYLOAD2 = '<img src=x onerror="window.__aegis_xss=1">'


ROUTE_RX = re.compile(r"""href=["']?(?:[^"'#\s>]*)#/([\w\-/]{1,40})""")
COMMON_ROUTES = ("search", "login", "register", "contact", "about", "feedback", "profile", "basket", "forgot-password")
HASH_PARAMS = ("q", "query", "search", "name")


def hash_routes(res) -> list[str]:
    """Single-page apps with #/route addresses: routes seen in links, plus common ones (only if the app uses #/ routing at all)."""
    found = []
    for t in res.texts.values():
        for m in ROUTE_RX.findall(t):
            r = m.strip("/")
            if r and r not in found:
                found.append(r)
    if not found:
        return []
    return (found + [r for r in COMMON_ROUTES if r not in found])[:14]


def _variants(url: str) -> list[tuple[str, str, str]]:
    p = urlparse(url)
    out = [("fragment", "", urlunparse(p._replace(fragment=PAYLOAD2)))]
    for k, _ in parse_qsl(p.query):
        q = [(kk, PAYLOAD if kk == k else v) for kk, v in parse_qsl(p.query)]
        out.append(("param", k, urlunparse(p._replace(query=urlencode(q)))))
    return out


async def run(aud, res, cookies: dict | None = None, cap: int = 20) -> tuple[list[Finding], str]:
    aud.g.require_profile("advanced")
    ok, why = jscrawl.available()
    if not ok:
        return [], f"not run: {why}"
    cands = [aud.base + "/"] + [u for u, i in res.pages.items() if i.get("status") == 200 and "html" in i.get("ctype", "")] + [u for u in getattr(res, "param_urls", [])]
    risky = re.compile(r"location\.(?:hash|search|href)|URLSearchParams|document\.(?:referrer|write|URL)|innerHTML|outerHTML|insertAdjacentHTML|\beval\(|\.html\(")
    weight = {u: len(set(risky.findall(re.sub(r"(?s)<(?!script)[^>]*>", "", res.texts.get(u, ""))))) + 5 * ("location.hash" in res.texts.get(u, "")) for u in cands}
    weight.update({u: 4 for u in getattr(res, "param_urls", {}) if u not in res.pages})      # known from a script only, never opened yet
    cands = cands[:1] + sorted(cands[1:], key=lambda u: -weight[u])                    # only so many pages fit in the time: first those whose own scripts read the address
    seen, urls = set(), []
    for u in cands:
        u = u.split("#")[0]
        if u not in seen and not crawler.UNSAFE_URL.search(u):
            seen.add(u); urls.append(u)
    urls = urls[:cap]
    hv = []                                                                 # (kind, param, url) for hash-routed apps
    for r in hash_routes(res):
        for prm in (HASH_PARAMS[:2] if r != "search" else HASH_PARAMS):
            hv.append(("hashroute", prm, f"{aud.base}/#/{r}?{prm}={PAYLOAD2}"))
    host = urlparse(aud.base).hostname
    found: dict = {}
    from playwright.async_api import async_playwright
    async with async_playwright() as pw:
        browser = await jscrawl._launch(pw)
        ctx = await browser.new_context(ignore_https_errors=True, user_agent=jscrawl.crawler_ua())
        if cookies:
            await ctx.add_cookies([{"name": k, "value": v, "domain": host, "path": "/"} for k, v in cookies.items()])

        async def gate(route):
            r = route.request; p = urlparse(r.url)
            if p.scheme in ("data", "blob", "about"):
                return await route.continue_()
            if r.resource_type in ("image", "font", "media") and "x" == p.path.strip("/"):
                return await route.abort()                                                   # the payload's own broken image
            if p.scheme not in ("http", "https") or not p.hostname or not aud.g.host_allowed(p.hostname) or r.method not in ("GET", "HEAD", "OPTIONS"):
                return await route.abort()
            return await route.continue_()
        await ctx.route("**/*", gate)
        page = await ctx.new_page()
        todo = [(u, v) for u in urls for v in _variants(u)] + [(aud.base + "/", v) for v in hv]
        for u, (kind, param, v) in todo:
            if True:
                try:
                    aud.g.check_url(v, "browser")
                    await aud.g.throttle()
                    try:
                        await page.evaluate("window.__aegis_xss=0")
                    except Exception:
                        pass
                    await page.goto(v, wait_until="load", timeout=12000)
                    await asyncio.sleep(0.9 if kind == "hashroute" else 0.25)
                    if kind == "hashroute":                                  # a hash change alone does not reload the page: reload so the app re-reads it
                        await page.reload(wait_until="load", timeout=12000)
                        await asyncio.sleep(0.9)
                    ran = await page.evaluate("window.__aegis_xss===1")
                except Exception:
                    continue
                if not ran:
                    continue
                key = (urlparse(u).path, kind, param) if kind != "hashroute" else ("#/" + v.split("#/")[1].split("?")[0], kind, param)
                if key in found:
                    continue
                reflected = False
                if kind == "param":
                    r = await aud.get(v)
                    reflected = r is not None and PAYLOAD in r.text
                found[key] = (u, kind, param, reflected)
        await browser.close()
    out = []
    for (path, kind, param), (u, k, prm, reflected) in found.items():
        dom = k in ("fragment", "hashroute") or not reflected
        out.append(Finding(
            title=f"{'DOM-based' if dom else 'Reflected'} cross-site scripting runs in a browser on {path} ({'URL fragment' if k == 'fragment' else 'route parameter ' + prm if k == 'hashroute' else 'parameter ' + prm})",
            category="injection", severity="high", asset=aud.host, source="aegis-domxss", url=u, rule_id=f"xss:runtime:{'dom' if dom else 'reflected'}:{path}:{prm or 'fragment'}",
            confidence="high", verification=V.CONFIRMED.value, cwe=["CWE-79"],
            evidence="A harmless marker payload placed in " + ("the URL fragment" if k == "fragment" else f"the '{prm}' parameter of the in-page route {path}" if k == "hashroute" else f"parameter '{prm}'") + " was executed as script by the page in AEGIS's own browser (a flag was set); " +
                     ("the server never sees a URL fragment, so the flaw is in the page's own JavaScript." if k in ("fragment", "hashroute") else "the raw server response " + ("contains the payload unescaped." if reflected else "does not contain it, so the page's JavaScript put it into the page.")),
            impact="An attacker can craft a link that runs their script in a victim's logged-in browser: steal the session, act as the user, read their records.",
            remediation="Never write untrusted text with innerHTML/document.write/eval; use textContent or a framework's escaping. Escape on output on the server. Add a Content-Security-Policy without 'unsafe-inline'."))
    return out, f"{len(urls)} pages x fragment/parameter variants loaded in a browser; {len(out)} ran the marker script"
