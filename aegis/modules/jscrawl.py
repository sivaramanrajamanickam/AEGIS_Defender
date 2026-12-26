"""Optional JavaScript-aware crawl using a real headless browser (Playwright).

Plain HTML crawling cannot see links, forms and API calls that a JavaScript app creates after the page loads.
This pass opens pages in a browser, lets the scripts run, and records the rendered links/forms plus the
background API calls (XHR/fetch) the page makes.

Safety, enforced inside the browser itself (not just by good manners):
* every request the browser makes is checked against ScopeGuard; out-of-scope hosts are aborted
* only GET/HEAD/OPTIONS are allowed to leave the browser - POST/PUT/PATCH/DELETE are aborted and counted,
  so scripts cannot create, change or delete data on the client's system
* images, fonts and media are not downloaded; navigation to logout/delete/pay-style URLs is aborted
* needs `pip install playwright` and a Chromium or Chrome; when missing the check says so (never silently skipped)
"""
from __future__ import annotations

import asyncio
import re
import time
from urllib.parse import urljoin, urlparse

from . import careful, crawler

try:                                    # optional dependency
    from playwright.async_api import async_playwright
except Exception:                        # pragma: no cover - exercised only where playwright is absent
    async_playwright = None


def available() -> tuple[bool, str]:
    if async_playwright is None:
        return False, "Playwright is not installed (pip install playwright). JavaScript-generated pages were NOT explored."
    return True, ""


async def _launch(pw, headless: bool = True, extra: tuple = ()):
    last = None
    # a visible window prefers the person's own Chrome/Edge (looks normal to the site); headless prefers the bundled Chromium
    order = ({}, {"channel": "chrome"}, {"executable_path": "/usr/bin/google-chrome"}, {"channel": "msedge"}) if headless else ({"channel": "chrome"}, {"channel": "msedge"}, {})
    for kw in order:
        try:
            return await pw.chromium.launch(headless=headless, args=(["--no-sandbox"] if headless else []) + list(extra), **kw)
        except Exception as e:           # try the next browser
            last = e
    raise RuntimeError(f"no usable Chromium/Chrome/Edge found ({type(last).__name__}). Run: playwright install chromium")


async def render_crawl(aud, res: crawler.CrawlResult, cookies: dict | None = None, headers: dict | None = None,
                       label="anonymous", max_pages=40, max_seconds=240, storage: dict | None = None) -> dict:
    """Extend `res` in place with what a browser sees. Returns stats."""
    from .auth import _is_login_like
    ok, why = available()
    if not ok:
        raise RuntimeError(why)
    g, host = aud.g, urlparse(aud.base).hostname
    stats = {"rendered": 0, "new_pages": 0, "api_calls": set(), "blocked_writes": 0, "blocked_out_of_scope": 0, "blocked_unsafe": 0, "signed_out": 0}
    t0 = time.monotonic()
    async with async_playwright() as pw:
        browser = await _launch(pw)
        ctx = await browser.new_context(ignore_https_errors=True, user_agent=crawler_ua(), extra_http_headers=headers or {})
        if cookies:
            await ctx.add_cookies([{"name": k, "value": v, "domain": host, "path": "/"} for k, v in cookies.items()])

        async def gate(route):
            req = route.request
            u = req.url
            p = urlparse(u)
            if p.scheme in ("data", "blob", "about"):
                return await route.continue_()
            if req.resource_type in ("image", "font", "media"):
                return await route.abort()
            if p.scheme not in ("http", "https") or not p.hostname or not g.host_allowed(p.hostname):
                stats["blocked_out_of_scope"] += 1
                return await route.abort()
            if req.method not in ("GET", "HEAD", "OPTIONS"):
                stats["blocked_writes"] += 1
                return await route.abort()
            if crawler.UNSAFE_URL.search(u) and req.is_navigation_request():
                stats["blocked_unsafe"] += 1
                return await route.abort()
            if req.resource_type in ("xhr", "fetch"):
                stats["api_calls"].add(crawler.normalise(u))
            return await route.continue_()

        if storage and (storage.get("local") or storage.get("session")):      # signed-in state kept by a JavaScript app (browser login)
            import json
            await ctx.add_init_script("(()=>{try{if(location.hostname!==%s)return;const d=%s;for(const k in d.local||{})localStorage.setItem(k,d.local[k]);"
                                      "for(const k in d.session||{})sessionStorage.setItem(k,d.session[k]);}catch(e){}})()" % (json.dumps(host), json.dumps(storage)))
        await ctx.route("**/*", gate)
        page = await ctx.new_page()
        queue = [u for u, i in res.pages.items() if i.get("status") == 200 and "html" in i.get("ctype", "")][:max_pages]
        seen = set(queue)
        i = 0
        while i < len(queue) and stats["rendered"] < max_pages and time.monotonic() - t0 < max_seconds:
            url = queue[i]
            i += 1
            try:
                g.check_url(url, "browser")
                await g.throttle()
                resp = await page.goto(url, wait_until="networkidle", timeout=15000)
                await asyncio.sleep(0.3)
                html = await page.content()
                links = await page.eval_on_selector_all("a[href],area[href]", "els => els.map(e => e.href)")
                forms = await page.eval_on_selector_all("form", "fs => fs.map(f => ({action: f.action, method: (f.method||'get').toLowerCase(), "
                                                                "inputs: Array.from(f.elements).filter(x=>x.name).map(x=>({name:x.name,type:x.type||'text',value:x.type==='password'?'':(x.value||''),autocomplete:x.autocomplete||''}))}))")
            except Exception:
                continue
            stats["rendered"] += 1
            if label != "anonymous" and url in res.texts and _is_login_like(html) and not _is_login_like(res.texts[url]):
                stats["signed_out"] += 1                              # the site showed the sign-in page instead: keep what was read before
                if stats["signed_out"] >= 3:
                    break
                continue
            res.texts[url] = html[:600_000]
            info = res.pages.setdefault(url, {"depth": 9, "ctype": "text/html", "size": 0, "cache": ""})
            if info.get("status") in (0, None) and resp is not None:
                info["status"], info["via"] = resp.status, "browser"
            try:
                info["title"] = info.get("title") or (await page.title())[:200]
            except Exception:
                pass
            for f in forms:
                f["page"], f["action_url"], f["id"] = url, crawler.normalise(f["action"] or url), ""
                if not any(x["page"] == url and x["action_url"] == f["action_url"] and x["method"] == f["method"] for x in res.forms):
                    res.forms.append(f)
            for ln in links:
                try:
                    u = crawler.normalise(ln)
                except ValueError:
                    continue
                p = urlparse(u)
                if not p.hostname or not g.host_allowed(p.hostname):
                    res.external.add(p.hostname or "")
                    continue
                if crawler.STATIC_EXT.search(u) or crawler.UNSAFE_URL.search(u) or careful.changes_data(urlparse(u).path) or u in seen:
                    continue
                seen.add(u)
                if u not in res.pages:
                    res.pages[u] = {"status": 0, "depth": 9, "ctype": "text/html", "size": 0, "title": "", "cache": "", "via": "browser"}
                    stats["new_pages"] += 1
                    queue.append(u)
        await browser.close()
    res.api_urls |= set(stats["api_calls"])
    for u in sorted(stats["api_calls"]):
        aud.assets.append({"type": "endpoint", "value": u, "source": f"browser ({label})"})
    return stats


def crawler_ua() -> str:
    """The same name as every other request of AEGIS: some sites end a session that suddenly comes from another browser."""
    from .auth import UA
    return UA
