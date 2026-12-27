"""Which old URLs from web archives (gau / waybackurls) still answer today?

The archive tools send nothing to the client. This step then checks the few most interesting URLs
with ordinary GET requests (scope-checked and throttled), because a forgotten backup, config file or admin
page that still responds is a real weakness, while an archive entry alone proves nothing.

Single-page apps answer HTTP 200 for any path, so every candidate is compared with a request for a random
path that cannot exist; answers that look like that "catch-all" page are NOT reported.
"""
from __future__ import annotations

import hashlib
import re
import secrets
from urllib.parse import urlparse

import httpx

from ..models import Finding, Verification as V
from . import careful

SENSITIVE_FILE = re.compile(r"(?i)(\.(env|sql|bak|backup|old|orig|save|swp|zip|tar|tgz|gz|7z|rar|log|ini|conf|config|cfg|yml|yaml|pem|key|pfx|p12|kdbx|dump|db|sqlite3?|xlsx?|csv)$|/\.(git|svn|hg|env|aws|ssh|htpasswd)\b|(^|/)(wp-config|config|database|settings|web)\.(php|json|xml|ya?ml|bak|old|txt)\b|id_rsa)")
ADMINISH = re.compile(r"(?i)/(admin|administrator|phpmyadmin|adminer|manager|console|debug|backup|backups|dump|old|test|staging|dev|private|internal|swagger|api-docs|actuator|\.well-known/security)(/|$|\?)")
STATIC = re.compile(r"(?i)\.(png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|mp[34]|webp|map)(\?|$)")
UA = "AEGIS-Assessment/0.1 (authorised security assessment)"


def pick(urls: list[str], cap: int = 40) -> list[tuple[str, str]]:
    """The most interesting URLs, one per path: (url, kind) where kind is 'file' or 'admin'."""
    seen, files, admin = set(), [], []
    for u in urls:
        p = urlparse(u)
        key = p.path.rstrip("/") or "/"
        if key in seen or key == "/" or STATIC.search(p.path):
            continue
        if SENSITIVE_FILE.search(p.path):
            seen.add(key); files.append((u.split("#")[0], "file"))
        elif ADMINISH.search(p.path + ("?" if p.query else "")):
            seen.add(key); admin.append((u.split("#")[0], "admin"))
    return (files + admin)[:cap]


def _sig(r: httpx.Response) -> tuple:
    return (r.status_code, len(r.content), hashlib.sha1(r.content[:3000], usedforsecurity=False).hexdigest())


def _like_catchall(r: httpx.Response, base: httpx.Response | None) -> bool:
    if base is None or base.status_code != r.status_code:
        return False
    a, b = len(r.content), len(base.content)
    return (_sig(r)[2] == _sig(base)[2]) or (min(a, b) / max(a, b, 1) > 0.97 and "html" in r.headers.get("content-type", "") and "html" in base.headers.get("content-type", ""))


async def verify(guard, base_url: str, urls: list[str], cap: int = 40, origin: str = "A public web archive recorded this URL", tool: str = "aegis-history") -> tuple[list[Finding], str]:
    cands = pick(urls, cap)
    if not cands:
        return [], f"{len(urls)} archived URLs; none looked like a backup, config file or admin page"
    host = urlparse(base_url).hostname
    out, live, checked = [], 0, 0
    async with httpx.AsyncClient(headers={"User-Agent": UA}, timeout=15, verify=False, follow_redirects=False, event_hooks=careful.Gate().hooks()) as c:     # nosec B501 - cert validity is reported by the TLS checks
        async def get(u):
            guard.check_url(u, "history")
            await guard.throttle()
            try:
                return await c.get(u)
            except httpx.HTTPError:
                return None
        base = await get(base_url.rstrip("/") + "/aegis-" + secrets.token_hex(6) + "-does-not-exist")
        for u, kind in cands:
            try:
                r = await get(u)
            except Exception:                 # scope refusal etc.: skip this URL, keep going
                continue
            checked += 1
            if r is None or r.status_code != 200 or not r.content or _like_catchall(r, base):
                continue
            ctype = r.headers.get("content-type", "")
            live += 1
            path = urlparse(u).path
            looks_data = kind == "file" and "html" not in ctype
            sev, ver = ("high", V.LIKELY.value) if looks_data else (("low", V.NEEDS_MANUAL.value) if kind == "admin" else ("medium", V.NEEDS_MANUAL.value))
            out.append(Finding(
                title=(("Sensitive-looking file can be downloaded: " if kind == "file" else "Admin or internal page answers: ") if tool != "aegis-history" else ("Old sensitive-looking file still downloadable: " if kind == "file" else "Old admin/internal path still answers: ")) + path,
                category="exposure", severity=sev, asset=host, source=tool, url=u,
                evidence=f"{origin}; today it answers HTTP 200 ({ctype or 'no content type'}, {len(r.content)} bytes) and differs from the site's normal 'page not found' answer.",
                confidence="medium", verification=ver, cwe=["CWE-538"] if kind == "file" else ["CWE-284"], rule_id=f"history:live:{path}",
                impact="Forgotten backups, exports and config files often hold passwords, database dumps or personal data; anyone can fetch them if the address is known." if kind == "file"
                else "Forgotten admin or test areas are common entry points and are often unpatched or unprotected.",
                remediation="Open the address and check what it is. If it is not meant to be public, delete it from the server (not just hide the link) and rotate any password or key it contained. Then ask the web server to deny that path."))
    return out, f"{len(urls)} archived URLs; checked the {checked} most interesting; {live} still answer and differ from the site's 'not found' page"
