"""Ready-made programs that run beside or behind the site: Tomcat, Struts, phpMyAdmin, phpLiteAdmin, a test mailbox.

A site often passes a folder on to another program (/tomcat/, /mailbox/). AEGIS opens each folder that it met on the site or in the source code, recognises the program by its
own page and then tests the flaw that program is known for. Two kinds of result, never mixed:
  confirmed  - the flaw itself was shown with something harmless (a computed number, a text file that is removed again, a picture tag in AEGIS' own message)
  likely     - only the version number says so
"""
from __future__ import annotations

import asyncio
import base64
import quopri
import re
import secrets
from urllib.parse import urlparse

from ..models import Finding, Verification as V
from ..scope import ScopeError
from . import crawler
from .probes import PASSWD
from .stateful import SKIP_FIELD, TEXTY, Stateful

MAX_PLACES = 26
SIGNS = [("tomcat", r"Apache Tomcat[/ ]?(\d+\.\d+\.\d+)?"), ("phpmyadmin", r"phpMyAdmin|pma_username"), ("phpliteadmin", r"phpLiteAdmin(?:[\s\S]{0,3000}?\bv(\d+\.\d+\.\d+(?:\.\d+)?))?"), ("mailhog", r"<title>MailHog|ng-app=\"mailhogApp\""),
         ("struts", r"(?i)struts")]
# program -> [(first version, last affected version, CVE, text, class, severity)]: public advisories of the makers, compared with the version that the program shows
KNOWN = {
    "phpmyadmin": [("4.8.0", "4.8.1", "CVE-2018-12613", "a signed-in user can make phpMyAdmin show or run files of the server", ["CWE-98"], "high")],
    "phpliteadmin": [("0", "1.9.8.2", "", "stored and reflected script injection in table names, addresses and row values", ["CWE-79"], "medium")],
}
FIX = {"phpmyadmin": "Update phpMyAdmin and allow it only from your own network.", "phpliteadmin": "Remove phpLiteAdmin from the live site (it is no longer maintained) and use a tool that only the administrator can reach."}


def _num(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v))


class Products(Stateful):
    def __init__(self, aud, sources):
        super().__init__(aud, sources)
        self.places: dict = {}                                     # folder -> page text
        self.names: dict = {}                                      # folder -> (program, version)

    def found(self, rule, title, sev, url, ev, impact, fix, cwe, cve="", ver=V.CONFIRMED.value, conf="high"):
        if rule not in self.rules:
            self.rules.add(rule)
            self.out.append(Finding(title=title, category="cve-detection" if cve else "exposure", severity=sev, asset=self.aud.host, source="aegis-products", url=url, rule_id=rule, confidence=conf,
                                    verification=ver, cwe=cwe, cve=[cve] if cve else [], evidence=ev, impact=impact, remediation=fix))

    async def look(self):
        """First folders of every known address, opened once as a visitor."""
        first: dict = {"/": None}
        for _, _, res in self.sources:
            for u in list(res.pages) + sorted(res.api_urls) + list(res.path_templates) + [f["action_url"] for f in res.forms]:
                p = urlparse(u)
                seg = p.path.split("/")
                if p.netloc == urlparse(self.aud.base).netloc and len(seg) > 1 and seg[1] and "{" not in seg[1] and not crawler.STATIC_EXT.search(seg[1]) and not crawler.UNSAFE_URL.search("/" + seg[1]):
                    first.setdefault("/" + seg[1] + ("" if "." in seg[1] else "/"), None)
        first.update({"/" + f.rule_id.split(":/", 1)[1]: None for f in self.aud.findings if f.rule_id.startswith("exposed:/") and f.rule_id.endswith("/")})
        for fo in list(first)[:60]:
            r = await self.req(self.sources[0][1], self.aud.base + fo)
            if r is None or r.status_code >= 500:
                continue
            head = r.text[:300_000]
            title = " ".join(re.findall(r"(?is)<title>(.*?)</title>|<h1[^>]*>(.*?)</h1>", head)[0]) if re.search(r"(?i)<title>|<h1", head) else ""
            for name, rx in SIGNS:
                m = re.search(rx, title) if name in ("struts", "tomcat") else re.search(rx, head)
                if m:
                    self.names[fo] = (name, (m.group(1) if m.lastindex else None) or "")
                    break
            self.places[fo] = head
        for fo, (name, v) in list(self.names.items()):
            if name == "phpmyadmin" and not v:
                r = await self.req(self.sources[0][1], self.aud.base + fo + "README")
                m = re.search(r"Version (\d+\.\d+\.\d+)", r.text[:2000]) if r is not None else None
                self.names[fo] = (name, m.group(1) if m else "")

    async def versions(self):
        for fo, (name, v) in self.names.items():
            for lo, hi, cve, what, cwe, sev in KNOWN.get(name, []):
                if v and _num(lo) <= _num(v) <= _num(hi):
                    self.found(f"product:{name}:{cve or 'known-flaws'}", f"{name} {v} at {fo} has a known flaw" + (f" ({cve})" if cve else ""), sev, self.aud.base + fo,
                               f"The program shows version {v}; versions {lo if lo != '0' else 'up'} to {hi} are affected: {what}. Judged by the version number, the flaw itself was not tried.",
                               "Attackers have ready-made programs for this flaw.", FIX[name], cwe, cve, V.LIKELY.value, "medium")

    async def struts(self):
        """CVE-2017-5638: the content type of a request is run as a small program. AEGIS only asks for an answer header with a multiplied number."""
        a, b = secrets.randbelow(800) + 100, secrets.randbelow(800) + 100
        ct = "%{#context['com.opensymphony.xwork2.dispatcher.HttpServletResponse'].addHeader('X-Aegis'," + f"{a}*{b}" + ")}.multipart/form-data"
        order = sorted(self.places, key=lambda fo: self.names.get(fo, ("",))[0] != "struts")
        acts = list(dict.fromkeys(u.split("?")[0] for _, _, res in self.sources for u in list(res.pages) + sorted(res.api_urls) if re.search(r"\.(action|do)(\?|$)", u)))
        for u in [self.aud.base + fo for fo in order[:MAX_PLACES]] + acts[:8]:
            r = await self.req(self.sources[0][1], u, headers={"Content-Type": ct})
            if r is not None and r.headers.get("x-aegis") == str(a * b):
                return self.found("kev-test:CVE-2017-5638", "Struts runs code that is written in a request header (CVE-2017-5638)", "critical", u,
                                  f"A content type that asks for the header 'X-Aegis' with {a} times {b} came back with that header and the result. Nothing else was run.",
                                  "Attackers run any command on the server. This flaw is on CISA's list of flaws that attackers really use.", "Update Struts to 2.3.32, 2.5.10.1 or later, then look for signs that somebody was there before you.", ["CWE-20", "CWE-94"], "CVE-2017-5638")

    async def tomcat(self):
        """CVE-2017-12615: a server that accepts uploads also accepts program files. AEGIS uploads one line of plain text with a random name, reads it and removes it."""
        for fo, (name, v) in self.names.items():
            if name != "tomcat":
                continue
            cl, nm, mk = self.sources[0][1], f"aegis-{secrets.token_hex(5)}.jsp", "aegis " + secrets.token_hex(8)
            url = self.aud.base + fo.rstrip("/") + "/" + nm
            r = await self.req(cl, url + "/", "PUT", content=mk.encode())
            if r is None or r.status_code not in (200, 201, 204):
                continue
            g = await self.req(cl, url)
            for u in (url + "/", url):                              # with the slash Tomcat treats it as a file, not as a program
                await self.req(cl, u, "DELETE")
            gone = await self.req(cl, url)
            left = gone is not None and gone.status_code == 200 and mk in gone.text
            if g is not None and mk in g.text:
                self.found("kev-test:CVE-2017-12615", f"Anyone can upload program files to the Tomcat server at {fo} (CVE-2017-12615)", "critical", self.aud.base + fo,
                           f"AEGIS stored one line of plain text as {nm} with a PUT request and read it back." + (" The file could NOT be removed again: delete it by hand." if left else " The file was removed again."),
                           "Attackers upload a program and run any command on the server. This flaw is on CISA's list of flaws that attackers really use.",
                           "Set 'readonly' back to true for Tomcat's default servlet and update Tomcat (7.0.81 or later); block PUT and DELETE in front of it.", ["CWE-434"], "CVE-2017-12615")

    async def mailbox(self):
        """A test mailbox that everybody can open, and what the site's own forms send to it."""
        for fo, (name, _) in self.names.items():
            if name != "mailhog":
                continue
            cl, api = self.sources[0][1], self.aud.base + fo.rstrip("/") + "/api/v2/messages?limit=30"
            r = await self.req(cl, api)
            if r is None or r.status_code != 200 or '"items"' not in r.text:
                continue
            self.found(f"product:mailhog:open:{fo}", f"The test mailbox at {fo} shows every e-mail of the site without a login", "high", self.aud.base + fo, "MailHog's message list answered without a login. The messages are not stored.",
                       "Password-reset links, names and messages of all users can be read by anyone. MailHog also shows the HTML of a message as it is.", "Remove the test mailbox from the live site, or put a login in front of it.", ["CWE-306"])
            for f, label, c in self.forms():
                fields = [x["name"] for x in f["inputs"] if x["name"] and x["type"] in TEXTY and not SKIP_FIELD.search(x["name"]) and re.search(r"(?i)message|body|comment|text|content|feedback|note", x["name"])]
                if not fields or not re.search(r"(?i)feedback|contact|mail|message|support|invite|share|newsletter", f["action_url"] + (f.get("page") or "")):
                    continue
                mk = "aeg" + secrets.token_hex(5)
                await self.submit(c, f, {fields[0]: f'{mk}<b data-aegis="{mk}">x</b><img src="/etc/passwd" alt="{mk}">'}, "aeg" + secrets.token_hex(2))
                msg = None
                for _ in range(4):
                    await asyncio.sleep(0.7)
                    q = await self.req(cl, api)
                    try:
                        msg = next((m for m in q.json().get("items", []) if mk in _decoded(m)), None) if q is not None else None
                    except ValueError:
                        break
                    if msg:
                        break
                if not msg:
                    continue
                text, path = _decoded(msg), urlparse(f["action_url"]).path
                if f'data-aegis="{mk}"' in text:
                    self.found(f"product:mailhog:stored-html:{path}", f"Text sent through {path} arrives as live HTML in the mailbox (stored XSS)", "high", f["action_url"],
                               "AEGIS sent a harmless tag through the form and found it unchanged in the HTML part of the message in the test mailbox.", "Whoever opens the message in a mailbox that shows HTML runs an attacker's script or fake page.",
                               "Encode visitors' text before it goes into an HTML e-mail, or send plain text.", ["CWE-79"])
                if PASSWD.search(text):
                    self.found("cve-test:CVE-2017-5223", f"The mail program of {path} attaches files of the server that a visitor names (PHPMailer, CVE-2017-5223)", "high", f["action_url"],
                               "AEGIS sent a picture tag that names a world-readable system file. The message in the test mailbox carried that file as an attachment. Only the fact is stored.",
                               "Attackers receive configuration files and passwords of your server by e-mail.", "Update PHPMailer to 5.2.22 or later, do not give visitors' HTML to msgHTML(), and set a base folder.", ["CWE-200"], "CVE-2017-5223")
                return

    async def go(self):
        await self.look()
        for name, fn in (("known versions", self.versions), ("Struts", self.struts), ("Tomcat uploads", self.tomcat), ("test mailbox", self.mailbox)):
            try:
                await fn()
            except ScopeError:
                raise
            except Exception as e:  # noqa: BLE001 - one failing test must not hide the others; the reader is told
                self.notes.append(f"{name}: FAILED ({type(e).__name__}: {str(e)[:80]}), not assessed")


def _decoded(m) -> str:
    """All text of a message as MailHog stores it, with its attachments decoded."""
    out = []

    def part(p):
        if not isinstance(p, dict):
            return
        body, head = p.get("Body") or "", {k.lower(): " ".join(v) if isinstance(v, list) else str(v) for k, v in (p.get("Headers") or {}).items()}
        enc = head.get("content-transfer-encoding", "").lower()
        try:
            body = base64.b64decode(re.sub(r"\s", "", body)).decode("utf-8", "replace") if "base64" in enc else quopri.decodestring(body.encode()).decode("utf-8", "replace") if "quoted" in enc else body
        except ValueError:
            pass
        out.append(body)
        for q in ((p.get("MIME") or {}).get("Parts") or []):
            part(q)
    part(m.get("Content"))
    part({"MIME": m.get("MIME")})
    return "\n".join(out)


async def run(aud) -> tuple[list, str]:
    cfg = getattr(aud, "auth_cfg", None)
    sources = [("anonymous", aud.client, aud.crawl_res)] if aud.crawl_res else []
    sources += [(f"logged in as {k}", s.client, r) for k, (s, r) in aud._auth.items()]
    if not (cfg and cfg.write_approved and (cfg.manifest or {}).get("disposable")):
        return [], "not run: it uploads a text file and sends a message, so it needs the approval for writing tests and a target marked as disposable"
    if not sources:
        return [], "not run: nothing was crawled"
    p = Products(aud, sources)
    try:
        await p.go()
    except ScopeError as e:
        p.notes.append(f"stopped early: {e}")
    seen = ", ".join(f"{n} {v}".strip() + f" at {fo}" for fo, (n, v) in p.names.items()) or "no known program recognised"
    return p.out, f"{len(p.places)} folders opened; {seen}" + ("; " + "; ".join(p.notes) if p.notes else "")
