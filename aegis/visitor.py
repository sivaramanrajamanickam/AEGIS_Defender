"""Visitor view: what a website does to the person who opens it.

A website scanner asks whether a site can be broken into. This module opens a few pages in a fresh, isolated browser, lets everything load as it would for a visitor, and writes down what happens:
  layer 2  who else the page loads from, whether scripts are locked (integrity), and whether a script changed since the last look
  layer 3  redirects nobody asked for, invisible covers, hidden frames, permission requests, typed text that leaves for another site, downloads, commands put on the clipboard
  layer 4  where the traffic goes: reputation of those names, imitations of known names, DNS answers that changed

Rules this module keeps:
  * Loading something from another site is never a finding. It is listed. A warning needs observed behaviour, a bad reputation or a changed file; whatever stays unclear is marked needs_manual.
  * It behaves like a visitor and nothing more: no login, no cookies, one neutral click, only GET requests leave the browser. POST requests are stopped and noted, and so is every request that would carry the typed test text away.
  * One visit proves little. Bad adverts are shown to some visitors only, so a quiet result is reported as "nothing seen in N visits", never as "safe". A hacked router or DNS on the visitor's own side cannot be seen from here."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import ipaddress
import json
import re
import secrets
import tarfile
from dataclasses import dataclass, field
from urllib.parse import quote, urlparse

from .models import Finding
from .models import Verification as V
from .modules import jscrawl, malware
from .phishing import imitates, registered

VIEWS = {                                   # bad adverts look at who is visiting before they act
    "computer": {"viewport": {"width": 1280, "height": 800}},
    "phone, coming from a search engine": {"viewport": {"width": 390, "height": 844}, "is_mobile": True, "has_touch": True, "extra": {"referer": "https://www.google.com/"},
                                           "user_agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"},
}
COMMAND = re.compile(r"(?i)\b(powershell|pwsh|mshta|cmd(\.exe)?\s*/c|rundll32|regsvr32|certutil|bitsadmin|msiexec\s+/|osascript|(curl|wget)\b[^\n]{0,300}\|\s*(ba|z)?sh)\b")
WATCH = r"""(()=>{
 if(window.__aeg)return; Object.defineProperty(window,'__aeg',{value:1});
 const tell=(k,d)=>{try{window.aegis_note(JSON.stringify({k,...d,by:who(),click:!!(navigator.userActivation&&navigator.userActivation.hasBeenActive)}))}catch(e){}};
 const who=()=>{const s=String(new Error().stack||'').match(/https?:\/\/[^\s)]+/g)||[];const u=s.map(x=>x.replace(/(:\d+){1,2}$/,''));return u.length?u[u.length-1]:location.href};
 const wrap=(o,n,k,f)=>{try{if(!o||!o[n])return;const old=o[n];o[n]=function(...a){tell(k,f?f(a):{});return old.apply(this,a)}}catch(e){}};
 try{if(window.Notification){const N=window.Notification;N.requestPermission=function(){tell('permission',{what:'notifications'});return Promise.resolve('denied')}}}catch(e){}
 const no=(o,n,w,r)=>{try{if(o&&o[n])o[n]=function(...a){tell('permission',{what:w});return r(a)}}catch(e){}};
 const deny=()=>Promise.reject(new DOMException('denied','NotAllowedError'));
 no(navigator.geolocation&&Object.getPrototypeOf(navigator.geolocation),'getCurrentPosition','location',a=>{a[1]&&a[1]({code:1,message:'denied'})});
 no(navigator.geolocation&&Object.getPrototypeOf(navigator.geolocation),'watchPosition','location',a=>{a[1]&&a[1]({code:1,message:'denied'});return 0});
 no(navigator.mediaDevices&&Object.getPrototypeOf(navigator.mediaDevices),'getUserMedia','camera or microphone',deny);
 no(navigator.clipboard&&Object.getPrototypeOf(navigator.clipboard),'readText','reading the clipboard',deny);
 no(navigator.clipboard&&Object.getPrototypeOf(navigator.clipboard),'writeText','',a=>Promise.resolve());
 try{const c=navigator.clipboard&&Object.getPrototypeOf(navigator.clipboard);if(c){c.writeText=function(t){tell('clipboard',{text:String(t).slice(0,400)});return Promise.resolve()}}}catch(e){}
 try{const x=document.execCommand;document.execCommand=function(c){if(/copy/i.test(c)){const a=document.activeElement;tell('clipboard',{text:String((a&&a.value)||getSelection()).slice(0,400)});return true}return x.apply(this,arguments)}}catch(e){}
 wrap(window,'open','popup',a=>({url:String(a[0]||'').slice(0,300)}));
 wrap(window,'Worker','worker',a=>({url:String(a[0]||'').slice(0,300)}));
})()"""
LOOK = r"""()=>{
 const W=innerWidth,H=innerHeight,out={covers:[],frames:[],scripts:[],inputs:0};
 const site=h=>h;
 for(const e of document.querySelectorAll('body *')){const s=getComputedStyle(e);if(!/fixed|absolute/.test(s.position)||s.display==='none'||s.visibility==='hidden'||s.pointerEvents==='none')continue;
  const r=e.getBoundingClientRect();if(r.width*r.height<0.6*W*H)continue;const m=document.elementFromPoint(W/2,H/2);if(!(m===e||e.contains(m)))continue;
  const clear=parseFloat(s.opacity)<0.1||(!e.innerText.trim()&&/rgba\(\d+, \d+, \d+, 0(\.0\d*)?\)|transparent/.test(s.backgroundColor)&&s.backgroundImage==='none'&&!e.querySelector('img,video,canvas,svg'));
  const link=e.closest('a[href]')||e.querySelector('a[href]'),f=e.tagName==='IFRAME'?e:e.querySelector('iframe');
  out.covers.push({clear,to:link?link.href:f?f.src:'',id:(e.id||e.className||e.tagName).toString().slice(0,60)})}
 for(const f of document.querySelectorAll('iframe')){const r=f.getBoundingClientRect(),s=getComputedStyle(f);out.frames.push({src:f.src,hidden:r.width<=2||r.height<=2||s.display==='none'||s.visibility==='hidden'||parseFloat(s.opacity)<0.05||r.right<0||r.bottom<0})}
 for(const x of document.querySelectorAll('script[src],link[rel~=stylesheet][href]'))out.scripts.push({url:x.src||x.href,lock:!!x.integrity});
 out.inputs=document.querySelectorAll('input,textarea').length;return out}"""


@dataclass
class Visit:
    page: str
    view: str
    landed: str = ""
    moved: list = field(default_factory=list)           # addresses the main window went to by itself
    loads: list = field(default_factory=list)           # (url, kind, asked for by)
    stopped: list = field(default_factory=list)         # (url, reason)
    leaks: list = field(default_factory=list)           # hosts that would have received the typed test text
    inside: list = field(default_factory=list)          # addresses in the visitor's own network
    notes: list = field(default_factory=list)           # what the watcher in the page reported
    downloads: list = field(default_factory=list)
    after_click: list = field(default_factory=list)
    look: dict = field(default_factory=dict)
    bodies: dict = field(default_factory=dict)          # script url -> bytes
    dead: set = field(default_factory=set)              # outside names that did not answer: what they would have done is unknown
    error: str = ""


def forms_of(w: str) -> list[str]:
    b = w.encode()
    return list({w, quote(w, safe=""), base64.b64encode(b).decode().rstrip("=")[:-1], b.hex(), w[::-1]})


def private(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return host == "localhost" or host.endswith((".local", ".lan", ".home", ".internal")) or host in ("router", "fritz.box", "routerlogin.net", "tplinkwifi.net")


class Visitor:
    def __init__(self, url: str, own: tuple = (), rules: str = "", settle: float = 2.0):
        """`rules`: Chromium host-resolver rules, used by the sample sites so that invented names lead to this machine."""
        self.url, self.host, self.rules, self.settle = url, urlparse(url).hostname or "", rules, settle
        self.home = {registered(self.host), *own}
        self.start_private = private(self.host)

    def mine(self, url_or_host: str) -> bool:
        h = urlparse(url_or_host).hostname if "://" in url_or_host else url_or_host
        return not h or h == self.host or not re.fullmatch(r"[\d.]+|.*:.*", h) and registered(h) in self.home

    async def visit(self, browser, page_url: str, view: str) -> Visit:
        v, o = Visit(page_url, view), dict(VIEWS[view])
        extra, word = o.pop("extra", None), "aeg" + secrets.token_hex(6)
        shapes, clicked, typed = forms_of(word), False, False
        ctx = await browser.new_context(ignore_https_errors=True, accept_downloads=False, service_workers="block", **o)
        ctx.set_default_timeout(8000)

        async def note(_src, text):
            if len(v.notes) < 200:
                v.notes.append(json.loads(text))
        await ctx.expose_binding("aegis_note", note)
        await ctx.add_init_script(WATCH)

        async def gate(route):
            r = route.request
            p = urlparse(r.url)
            if p.scheme in ("data", "blob", "about"):
                return await route.continue_()
            foreign = not self.mine(r.url)
            sent = r.url + " " + (r.post_data or "" if r.method != "GET" else "") + " " + str(r.headers.get("x-data", ""))
            if typed and foreign and any(s in sent for s in shapes):
                v.leaks.append(p.hostname)
                return await route.abort()
            if foreign and private(p.hostname or "") and not self.start_private:
                v.inside.append(f"{p.scheme}://{p.netloc}")
                return await route.abort()
            if r.method not in ("GET", "HEAD", "OPTIONS"):
                v.stopped.append((r.url[:300], r.method))
                return await route.abort()
            top = False
            if r.is_navigation_request():
                try:
                    top = r.frame.parent_frame is None
                except Exception:  # noqa: BLE001 - a window that is only just opening: it cannot be the page we visit
                    if foreign:
                        v.after_click.append(r.url[:300])
                        return await route.abort()
            if top and foreign and r.url != page_url:
                (v.after_click if clicked else v.moved).append(r.url[:300])
                return await route.abort()                        # noted, not followed
            if len(v.loads) < 600:
                try:
                    by = r.frame.url
                except Exception:  # noqa: BLE001 - the frame is gone already
                    by = ""
                v.loads.append((r.url, r.resource_type, by))
            return await route.continue_()
        await ctx.route("**/*", gate)
        page = await ctx.new_page()

        async def body(resp):
            if resp.request.resource_type == "script" and resp.status == 200 and len(v.bodies) < 80:
                try:
                    v.bodies[resp.url] = (await resp.body())[:3_000_000]
                except Exception:  # noqa: BLE001 - body already gone
                    pass
        page.on("response", lambda r: asyncio.ensure_future(body(r)))
        page.on("requestfailed", lambda r: v.dead.add(urlparse(r.url).hostname) if not self.mine(r.url) and r.url in {u for u, *_ in v.loads} and "ABORTED" not in str(r.failure) else None)
        page.on("dialog", lambda d: asyncio.ensure_future(d.dismiss()))
        page.on("download", lambda d: v.downloads.append((d.url[:300], clicked)))
        ctx.on("page", lambda p: p is not page and v.notes.append({"k": "window", "url": p.url, "click": clicked, "by": ""}))
        try:
            await page.goto(page_url, wait_until="load", timeout=15000, **({"referer": extra["referer"]} if extra else {}))
        except Exception as e:  # noqa: BLE001 - shown to the reader; a page that jumps away at once also ends here
            v.error = "" if v.moved or v.downloads else f"{type(e).__name__}: {str(e)[:120]}"
        try:
            await page.wait_for_timeout(int(self.settle * 1000))
            v.landed = page.url
            v.look = await page.evaluate(LOOK)
            typed = True
            for box in (await page.query_selector_all("input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=submit]):not([type=button]):not([type=file]),textarea"))[:8]:
                try:                                              # typed like a person, never sent: no form is submitted
                    await box.type(word, timeout=1500)
                except Exception:  # noqa: BLE001 - not every box takes text
                    try:
                        await box.evaluate("(e,w)=>{e.value=w;for(const t of ['input','keyup','change'])e.dispatchEvent(new Event(t,{bubbles:true}))}", word)
                    except Exception:  # noqa: BLE001
                        continue
            if v.look.get("inputs"):
                await page.evaluate("()=>document.activeElement&&document.activeElement.blur()")
                await page.wait_for_timeout(700)
            spot = await page.evaluate("()=>{for(let y=innerHeight-6;y>0;y-=23)for(let x=4;x<innerWidth;x+=97){const e=document.elementFromPoint(x,y);if(e&&/^(BODY|HTML|MAIN|SECTION|DIV|P)$/.test(e.tagName)&&!e.closest('a,button,input,label,[onclick],[role=button]'))return [x,y]}return null}")
            if spot:
                clicked = True
                await page.mouse.click(*spot)
                await page.wait_for_timeout(900)
        except Exception as e:  # noqa: BLE001 - shown to the reader
            v.error = v.error or f"{type(e).__name__}: {str(e)[:120]}"
        await ctx.close()
        return v

    async def run(self, pages: list[str]) -> list[Visit]:
        ok, why = jscrawl.available()
        if not ok:
            raise RuntimeError(why)
        async with jscrawl.async_playwright() as pw:
            browser = await jscrawl._launch(pw, extra=(f"--host-resolver-rules={self.rules}",) if self.rules else ())
            out = await asyncio.gather(*[self.visit(browser, p, w) for p in pages for w in VIEWS])
            await browser.close()
        return list(out)


# ------------------------------------------------------------------ judging
def judge(vis: Visitor, visits: list[Visit], bad_names: dict | None = None) -> tuple[list[Finding], list[dict]]:
    """(warnings, list of outside parties). `bad_names`: name -> why it has a bad reputation."""
    out: list[Finding] = []
    seen: set[str] = set()

    def add(rule, title, sev, url, ev, impact, fix, ver=V.CONFIRMED.value, cwe=("CWE-829",)):
        if rule not in seen:
            seen.add(rule)
            out.append(Finding(title=title, category="visitor-safety", severity=sev, asset=vis.host, source="aegis-visitor", url=url, rule_id=rule, confidence="high" if ver == V.CONFIRMED.value else "medium", verification=ver, cwe=list(cwe), evidence=ev, impact=impact, remediation=fix))
    clean_up = "Find the script or advert that does this (the evidence names it), remove it, and ask its provider. If nobody placed it there on purpose, treat the site as hacked: change the administrator passwords and compare the files with a clean copy."
    for page in dict.fromkeys(v.page for v in visits):
        same = [v for v in visits if v.page == page]
        jumped = [v for v in same if v.moved]
        path = urlparse(page).path or "/"
        if jumped:
            some = len(jumped) < len(same)
            add(f"visitor:redirect:{path}", f"{path} sends visitors to another site by itself" + (", but only some of them" if some else ""), "critical" if some else "high", page, f"Seen as: {'; '.join(v.view for v in jumped)}. Destination: {urlparse(jumped[0].moved[0]).hostname}. Nobody clicked." + (" The other visit stayed on the page, which is typical for hidden malware." if some else ""),
                "Visitors land on scam or malware pages.", clean_up, V.CONFIRMED.value if some else V.LIKELY.value, ("CWE-601",))
        for v in same:
            for h in dict.fromkeys(v.leaks):
                add(f"visitor:typed-text-sent:{h}", f"{path}: what visitors type is sent to another site ({h})", "critical", page, "AEGIS typed a random word into the boxes and did not submit the form. A request with that word was about to leave for the other site; AEGIS stopped it.", "Passwords or card numbers can be stolen while they are typed.", clean_up, cwe=("CWE-506", "CWE-359"))
            for u, clicked in v.downloads:
                if not clicked:
                    add(f"visitor:download:{urlparse(u).hostname}", f"{path} starts a download that nobody asked for", "high", page, f"From {urlparse(u).hostname}, without a click. The file was not saved.", "Visitors may open a harmful program.", clean_up, cwe=("CWE-494",))
            if v.inside:
                add(f"visitor:home-network:{path}", f"{path} tries to reach devices in the visitor's own network", "high", page, f"Stopped requests to {', '.join(sorted(set(v.inside))[:4])}.", "This is how websites attack home routers and change their DNS settings.", clean_up, cwe=("CWE-918",))
            for c in v.look.get("covers", []):
                if c["clear"] and c["to"] and not vis.mine(c["to"]):
                    add(f"visitor:invisible-cover:{path}", f"{path}: an invisible layer over the page catches every click", "high", page, f"A transparent element ('{c['id']}') covers most of the window and leads to {urlparse(c['to']).hostname}.", "Visitors click on something they cannot see.", clean_up, cwe=("CWE-1021",))
            for n in v.notes:
                by = urlparse(n.get("by", "")).hostname or "the page itself"
                if n["k"] == "clipboard" and COMMAND.search(n.get("text", "")):
                    add(f"visitor:clipboard-command:{path}", f"{path} puts a system command on the visitor's clipboard", "critical", page, f"Placed there by {by}. Fake 'prove you are human' pages then ask the visitor to paste it. The command was not run.", "The visitor installs malware with their own hands.", clean_up, cwe=("CWE-506",))
                if n["k"] == "permission" and not n.get("click"):
                    other = not vis.mine(n.get("by", ""))
                    add(f"visitor:permission:{n['what']}:{by}", f"{path} asks for {n['what']} as soon as it opens" + (f", on behalf of {by}" if other else ""), "medium" if other else "low", page, "Asked without a click by the visitor. AEGIS refused.", "Unwanted notifications are a common way to spread scams.", "Ask only after the visitor chose the function, and never let an outside script ask.", V.CONFIRMED.value if other else V.NEEDS_MANUAL.value, ("CWE-1021",))
            away = [u for u in v.after_click if not vis.mine(u) and not any(u in x.moved for x in same)] + [n["url"] for n in v.notes if n["k"] == "popup" and n.get("url", "").startswith("http") and not vis.mine(n["url"])]
            if away:
                add(f"visitor:click-hijack:{path}", f"{path}: a click on an empty spot opens another site", "high", page, f"AEGIS clicked once where there is nothing to click. Destination: {urlparse(away[0]).hostname}.", "Visitors are led to pages they did not choose, a typical sign of bad adverts.", clean_up, V.CONFIRMED.value, ("CWE-1021",))
            for u, b in v.bodies.items():
                if not vis.mine(u):
                    for f in malware.scan_page(b.decode("utf-8", "replace"), u, vis.host):
                        if f.severity in ("high", "critical") and f.verification != V.NEEDS_MANUAL.value:
                            add(f"visitor:script-sign:{f.rule_id}:{urlparse(u).hostname}", f"An outside script shows signs of harm: {f.title}", f.severity, u, f"Loaded by {path}. {f.evidence}", f.impact, clean_up, V.LIKELY.value, ("CWE-506",))
    # who else is there: a list, not a verdict
    parties: dict[str, dict] = {}
    for v in visits:
        lock = {s["url"]: s["lock"] for s in v.look.get("scripts", [])}
        hidden = {f["src"] for f in v.look.get("frames", []) if f["hidden"]}
        for u, kind, _by in v.loads:
            h = urlparse(u).hostname
            if not h or vis.mine(u):
                continue
            p = parties.setdefault(h, {"host": h, "kinds": set(), "scripts": set(), "unlocked": set(), "later": set(), "hidden_frame": False, "pages": set()})
            p["kinds"].add(kind)
            p["pages"].add(urlparse(v.page).path or "/")
            if kind == "script":
                p["scripts"].add(u.split("?")[0])
                (p["unlocked"] if u in lock and not lock[u] else p["later"] if u not in lock else set()).add(u.split("?")[0])
            p["hidden_frame"] |= kind == "document" and u in hidden
        for u, _why in v.stopped:
            if (h := urlparse(u).hostname) and not vis.mine(u):
                parties.setdefault(h, {"host": h, "kinds": set(), "scripts": set(), "unlocked": set(), "later": set(), "hidden_frame": False, "pages": {urlparse(v.page).path or "/"}})["kinds"].add("sends data")
    for h, p in parties.items():
        why = (bad_names or {}).get(h) or (bad_names or {}).get(registered(h))
        fake = imitates(h, tuple(vis.home))
        if why:
            add(f"visitor:bad-reputation:{h}", f"The site loads from {h}, which has a bad reputation", "high", vis.url, f"{why}. Loaded: {', '.join(sorted(p['kinds']))}.", "Visitors' browsers run or show content from a place known for harm.", clean_up, V.LIKELY.value)
        elif fake:
            add(f"visitor:imitation:{h}", f"The site loads from {h}, a name that imitates another one", "medium", vis.url, f"The name looks like {fake}. Loaded: {', '.join(sorted(p['kinds']))}.", "Card thieves often use names that look like well-known services.", "Check with whoever built the site whether this address is meant to be there.", V.NEEDS_MANUAL.value, ("CWE-506",))
        if p["hidden_frame"] and why:
            add(f"visitor:hidden-frame:{h}", f"A hidden frame shows content from {h}", "high", vis.url, "The frame is there but cannot be seen, and its address has a bad reputation.", "Hidden frames load malware unnoticed.", clean_up, V.LIKELY.value)
    rows = [{k: sorted(x) if isinstance(x, set) else x for k, x in p.items()} for _, p in sorted(parties.items())]
    return out, rows


# ------------------------------------------------------------------ change since the last look
FIXED = re.compile(r"(?i)(@|[/._-]v?)\d+\.\d+(\.\d+)?|[._-][0-9a-f]{8,}\.")


def snapshot(vis: Visitor, visits: list[Visit], dns: dict | None = None) -> dict:
    s = {u.split("?")[0]: hashlib.sha256(b).hexdigest() for v in visits for u, b in v.bodies.items()}
    return {"site": vis.host, "scripts": dict(sorted(s.items())), "outside": sorted({h for v in visits for u, *_ in v.loads if (h := urlparse(u).hostname) and not vis.mine(u)}), "dns": dns or {}}


def compare(old: dict, new: dict, vis: Visitor) -> list[Finding]:
    out = []

    def add(rule, title, sev, ev, fix):
        out.append(Finding(title=title, category="visitor-safety", severity=sev, asset=vis.host, source="aegis-visitor", url=vis.url, rule_id=rule, confidence="medium", verification=V.NEEDS_MANUAL.value, cwe=["CWE-494"], evidence=ev, impact="A provider or an attacker changed what visitors receive.", remediation=fix))
    for u, h in new["scripts"].items():
        if u in old.get("scripts", {}) and old["scripts"][u] != h:
            fixed = bool(FIXED.search(urlparse(u).path))
            if fixed or not vis.mine(u):
                add(f"visitor:script-changed:{u}", "A script with a fixed version number changed its content" if fixed else "An outside script changed since the last look", "high" if fixed else "low", f"{u}: fingerprint {old['scripts'][u][:12]} before, {h[:12]} now." + (" A file with a version in its name should never change." if fixed else " Many providers update their scripts; compare the date with their news."), "Compare the file with the provider's original. Lock outside scripts with an integrity value, or host them yourself.")
    fresh = [h for h in new["outside"] if h not in old.get("outside", [])]
    if fresh and old.get("outside") is not None:
        add("visitor:new-parties", f"New outside addresses since the last look: {', '.join(fresh[:6])}", "low", f"{len(fresh)} name(s) that the site did not load from before.", "Ask whoever maintains the site whether these were added on purpose.")
    for kind, vals in new.get("dns", {}).items():
        was = old.get("dns", {}).get(kind)
        if was and vals and kind == "NS" and set(was) != set(vals):
            add("visitor:dns-changed:NS", "The site's name servers changed since the last look", "medium", f"Before: {', '.join(was)}. Now: {', '.join(vals)}.", "Confirm the change with whoever manages the domain. If nobody made it, contact the registrar at once.")
    return out


# ------------------------------------------------------------------ reputation, DNS and original files
def _resolve(name: str, server: str, kind="A") -> list[str] | None:
    """Answers, [] for 'no such name', None when the question could not be asked."""
    import dns.exception
    import dns.resolver
    r = dns.resolver.Resolver(configure=False)
    r.nameservers, r.lifetime = [server], 3
    try:
        return sorted(str(x).rstrip(".") for x in r.resolve(name, kind))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, OSError):
        return None


def reputation(names: list[str], ask=_resolve) -> tuple[dict, str]:
    """Two public DNS services refuse names that are known for malware or phishing. A name that the ordinary service of the same provider knows and the protecting one refuses is on such a list."""
    bad, unasked = {}, 0
    for n in names[:60]:
        if private(n):
            continue
        plain, guarded = ask(n, "1.1.1.1"), ask(n, "1.1.1.2")
        if plain is None or guarded is None:
            unasked += 1
        elif plain and set(plain) != {"0.0.0.0"} and set(guarded) == {"0.0.0.0"}:  # nosec B104 - an answer that means 'blocked'
            bad[n] = "Cloudflare's protecting DNS service refuses this name as harmful"
        elif plain and (q9 := ask(n, "9.9.9.9")) == [] and ask(n, "9.9.9.10"):
            bad[n] = "Quad9's protecting DNS service refuses this name as harmful"
    return bad, f"{unasked} name(s) could not be checked" if unasked else ""


def packaged(url: str) -> tuple[str, str, str]:
    """(package, version, file) for a script served from a public copy of the npm library store."""
    m = re.match(r"https://(?:cdn\.jsdelivr\.net/npm|unpkg\.com)/((?:@[\w.-]+/)?[\w.-]+)@(\d+\.\d+\.\d+[\w.-]*)/([\w./-]+)$", url)
    return m.groups() if m else ("", "", "")


async def altered(bodies: dict, fetch) -> list[tuple[str, str]]:
    """Scripts that differ from the original file in the npm store. `fetch(url)` returns bytes or None."""
    out = []
    for u, b in list(bodies.items())[:30]:
        pkg, ver, path = packaged(u)
        if not pkg:
            continue
        t = await fetch(f"https://registry.npmjs.org/{pkg}/-/{pkg.split('/')[-1]}-{ver}.tgz")
        if not t:
            continue
        try:
            with tarfile.open(fileobj=io.BytesIO(t), mode="r:gz") as tar:
                f = tar.extractfile("package/" + path)          # read in memory only, nothing is unpacked to disk
                if f is not None and f.read(3_000_001)[:3_000_000] != b:
                    out.append((u, f"{pkg} {ver}"))
        except (KeyError, tarfile.TarError, OSError):
            continue                                              # made by the server itself (for example shortened): no original to compare with
    return out


async def check(url: str, pages: list[str] | None = None, own: tuple = (), online: bool = True, old: dict | None = None, rules: str = "", ask=_resolve, fetch=None, settle: float = 2.0) -> dict:
    vis = Visitor(url, own, rules, settle)
    visits = await vis.run(list(dict.fromkeys([url] + (pages or [])))[:6])
    names = sorted({h for v in visits for u, *_ in v.loads for h in [urlparse(u).hostname] if h and not vis.mine(u)} | {h for v in visits for u in v.moved if (h := urlparse(u).hostname)})
    notes, bad, dns = [], {}, {}
    if online:
        loop = asyncio.get_running_loop()
        bad, note = await loop.run_in_executor(None, reputation, names, ask)
        notes += [note] if note else []
        if not vis.start_private:
            for k in ("NS", "A"):
                if got := await loop.run_in_executor(None, ask, registered(vis.host) if k == "NS" else vis.host, "1.1.1.1", k):
                    dns[k] = got
    else:
        notes.append("reputation, DNS and original files not checked (offline)")
    found, parties = judge(vis, visits, bad)
    if online and fetch:
        for u, what in await altered({k: b for v in visits for k, b in v.bodies.items()}, fetch):
            found.append(Finding(title=f"A library differs from its original ({what})", category="visitor-safety", severity="critical", asset=vis.host, source="aegis-visitor", url=u, rule_id=f"visitor:library-altered:{what}", confidence="high", verification=V.LIKELY.value, cwe=["CWE-494"],
                                 evidence="The served file is not the same, byte for byte, as the file its author published.", impact="Somebody may have added code that runs for every visitor.", remediation="Replace the file with the original and lock it with an integrity value."))
    snap = snapshot(vis, visits, dns)
    if old:
        found += compare(old, snap, vis)
    failed = [v for v in visits if v.error]
    notes += [f"{v.page} as {v.view}: {v.error}" for v in failed[:4]]
    dead = sorted({h for v in visits for h in v.dead if h})
    notes += [f"NOT ASSESSED, because they did not answer: {', '.join(dead[:12])}"] if dead else []
    worked = len(visits) - len(failed)
    return {"findings": found, "parties": parties, "snapshot": snap, "visits": len(visits), "worked": worked, "notes": notes, "verdict": ("INCONCLUSIVE: no page could be opened" if not worked else f"{len(found)} warning(s)" if found else f"nothing harmful seen in {worked} visit(s)" + (f", but {len(dead)} outside address(es) did not answer and were not assessed" if dead else "") + "; this is not proof that the site is safe")}
