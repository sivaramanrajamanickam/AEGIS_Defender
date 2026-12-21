"""Runtime XSS verification in a real browser (advanced profile only).

For crawled pages AEGIS loads the page with a harmless marker payload in (a) the URL fragment and (b) each query parameter and checks
whether the payload RAN (it sets a flag in AEGIS's own browser; nothing is sent to the site beyond the GET request itself).
  fragment-only trigger  -> DOM-based XSS (the server never sees the fragment)
  parameter trigger      -> reflected XSS, or DOM-based if the raw server response does not contain the payload
Every browser request is checked against the scope guard; writes are blocked."""
from __future__ import annotations

import asyncio
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from ..models import Finding, Verification as V
from . import crawler, jscrawl

PAYLOAD = '"><img src=x onerror="window.__aegis_xss=1">'
PAYLOAD2 = '<img src=x onerror="window.__aegis_xss=1">'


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
    seen, urls = set(), []
    for u in cands:
        u = u.split("#")[0]
        if u not in seen and not crawler.UNSAFE_URL.search(u):
            seen.add(u); urls.append(u)
    urls = urls[:cap]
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
        for u in urls:
            for kind, param, v in _variants(u):
                try:
                    aud.g.check_url(v, "browser")
                    await aud.g.throttle()
                    await page.goto(v, wait_until="load", timeout=12000)
                    await asyncio.sleep(0.25)
                    ran = await page.evaluate("window.__aegis_xss===1")
                except Exception:
                    continue
                if not ran:
                    continue
                key = (urlparse(u).path, kind, param)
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
        dom = k == "fragment" or not reflected
        out.append(Finding(
            title=f"{'DOM-based' if dom else 'Reflected'} cross-site scripting runs in a browser on {path} ({'URL fragment' if k == 'fragment' else 'parameter ' + prm})",
            category="injection", severity="high", asset=aud.host, source="aegis-domxss", url=u, rule_id=f"xss:runtime:{'dom' if dom else 'reflected'}:{path}:{prm or 'fragment'}",
            confidence="high", verification=V.CONFIRMED.value, cwe=["CWE-79"],
            evidence="A harmless marker payload placed in " + ("the URL fragment" if k == "fragment" else f"parameter '{prm}'") + " was executed as script by the page in AEGIS's own browser (a flag was set); " +
                     ("the server never sees a URL fragment, so the flaw is in the page's own JavaScript." if k == "fragment" else "the raw server response " + ("contains the payload unescaped." if reflected else "does not contain it, so the page's JavaScript put it into the page.")),
            impact="An attacker can craft a link that runs their script in a victim's logged-in browser: steal the session, act as the user, read their records.",
            remediation="Never write untrusted text with innerHTML/document.write/eval; use textContent or a framework's escaping. Escape on output on the server. Add a Content-Security-Policy without 'unsafe-inline'."))
    return out, f"{len(urls)} pages x fragment/parameter variants loaded in a browser; {len(out)} ran the marker script"
