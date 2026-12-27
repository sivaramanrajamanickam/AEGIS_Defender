"""What strangers can already find out about a website without touching it (open sources, "OSINT").

Asked are public lists only: certificate logs (crt.sh, or Cert Spotter when it is down) for host names, Shodan InternetDB for ports and flaws seen on the server's address, the Wayback Machine for old addresses and documents. The site
itself gets no request from this module. Sent to those services are only the site's name and its public IP address. It looks at the site, not at people: names of persons are not searched for, and file
names are not printed, because on a school site they can hold names."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from collections import Counter
from urllib.parse import quote, unquote, urlparse

import httpx

from . import exploits
from .models import Finding, Verification as V

CRT, SPOT, IDB, CDX = "https://crt.sh/", "https://api.certspotter.com/v1/issuances", "https://internetdb.shodan.io/", "https://web.archive.org/cdx/search/cdx"
TELLING = re.compile(r"(?i)(?:^|[.-])(dev|develop|test|testing|stage|staging|uat|qa|old|backup|bak|beta|demo|sandbox|internal|intranet|admin|vpn|db|database|sql|git|gitlab|jenkins|jira|phpmyadmin|cpanel|webmail|ftp|remote|api-dev|preprod)\d*(?=[.-])")
DOCS = re.compile(r"(?i)\.(pdf|docx?|xlsx?|pptx?|csv|ods|odt|txt|rtf|zip|rar|7z|sql|bak|mdb|accdb)$")
SHEETS = {"xls", "xlsx", "csv", "ods", "mdb", "accdb", "sql", "bak", "zip", "rar", "7z"}
SHARED = re.compile(r"(?i)cloudflare|akamai|fastly|cloudfront|amazonaws|vercel|netlify|github\.io|googleusercontent|azure|render\.com|hostinger|1e100")


def applicable(host: str) -> str:
    """'' if the name can be looked up in public, else the reason why not."""
    h = (host or "").lower().rstrip(".")
    try:
        return "" if ipaddress.ip_address(h).is_global else "a private address is in no public list"
    except ValueError:
        pass
    if "." not in h or h.rsplit(".", 1)[-1] in ("local", "localhost", "test", "internal", "lan", "home", "example", "invalid"):
        return "a local name is in no public list"
    return ""


def domain_of(host: str) -> str:
    return re.sub(r"^www\.", "", host.lower().rstrip("."))


async def _ask(c: httpx.AsyncClient, address: str, /, **params):
    last = None
    for wait in (0, 4, 10):                        # crt.sh and the archive are often overloaded for a moment
        await asyncio.sleep(wait)
        try:
            r = await c.get(address, params=params or None)
        except httpx.HTTPError as e:
            last = type(e).__name__
            continue
        if r.status_code in (200, 404):
            return r
        last = f"HTTP {r.status_code}"
    raise RuntimeError(f"no answer ({last})")


def names(rows: list[dict], domain: str) -> list[str]:
    out = {n.strip().lower().lstrip("*.") for r in rows for n in str(r.get("name_value", "")).splitlines()}
    return sorted(n for n in out if n == domain or n.endswith("." + domain))


async def look(host: str, want_archive: bool = True, client: httpx.AsyncClient | None = None, resolve=None) -> tuple[list[Finding], list[dict], list[dict]]:
    """-> (findings, assets, [{'source', 'status', 'detail'}])"""
    findings: list[Finding] = []
    assets: list[dict] = []
    log: list[dict] = []
    why = applicable(host)
    if why:
        return [], [], [{"source": s, "status": "skipped", "detail": why} for s in ("certificate logs", "Shodan InternetDB", "web archive")]
    domain = domain_of(host)
    own = client is None
    c = client or httpx.AsyncClient(timeout=45, headers={"User-Agent": "AEGIS-Assessment"}, follow_redirects=True)

    def add(title, sev, rule, evidence, impact, fix, ver=V.CONFIRMED.value, **kw):
        findings.append(Finding(title=title, category="public-exposure", severity=sev, asset=host, source="aegis-leaks", rule_id=f"leak:{rule}", evidence=evidence, impact=impact, remediation=fix, verification=ver, **{"confidence": "high", "url": f"https://{host}/", "cwe": ["CWE-200"], **kw}))

    async def certificates():
        try:
            r = await _ask(c, CRT, q=f"%.{domain}", output="json")
            rows, where = r.json() if r.status_code == 200 and r.text.strip() else [], "crt.sh"
        except (RuntimeError, ValueError):                  # crt.sh is often down: a second reader of the same logs
            r = await _ask(c, SPOT, domain=domain, include_subdomains="true", expand="dns_names")
            rows, where = [{"name_value": "\n".join(x.get("dns_names") or [])} for x in (r.json() if r.status_code == 200 else [])], "Cert Spotter, first page only, because crt.sh did not answer"
        found = names(rows, domain)
        others = [n for n in found if n not in (host, domain, "www." + domain)]
        assets.extend({"type": "subdomain", "value": n, "source": "certificate log"} for n in others[:300])
        telling = [n for n in others if TELLING.search(n[: -len(domain)])]
        if telling:
            add(f"Names of test, old or internal areas are public ({len(telling)})", "low", "telling-names", f"Certificate logs, which anybody can search, list: {', '.join(telling[:12])}. AEGIS did not contact them.",
                "Test and old copies are often less protected and hold the same data. Attackers start their search with exactly these names.",
                "Check each name: does it still answer, and does it need to be public? Switch off what is not used, put the rest behind a login or VPN, and scan it separately with permission. A name cannot be removed from the logs.")
        return f"{len(found)} host names of {domain}, {len(telling)} sound like test or internal areas ({where})"

    async def address():
        ip = host
        try:
            ipaddress.ip_address(host)
        except ValueError:
            ip = await (resolve or _resolve)(host)
        if not ipaddress.ip_address(ip).is_global:
            return "the name leads to a private address, not asked"
        r = await _ask(c, IDB + ip)
        if r.status_code == 404:
            return "Shodan has nothing stored for the server's address"
        d = r.json()
        ports, cves, tags = d.get("ports") or [], d.get("vulns") or [], d.get("tags") or []
        shared = "cdn" in tags or any(SHARED.search(h) for h in d.get("hostnames") or [])
        whose = " The address belongs to a shared or protective service, so ports and flaws can belong to other customers." if shared else ""
        odd = [p for p in ports if p not in (80, 443)]
        if odd and not shared:
            add(f"Search engine for servers already lists {len(ports)} open ports", "low", "shodan-ports", f"Shodan stores for this server: ports {', '.join(map(str, ports[:20]))}.", "Attackers read this list instead of scanning, so your server never notices the search.",
                "Close every port that visitors do not need. Shodan updates its entry after some weeks.", confidence="medium")
        if cves:
            known = [x for x in map(exploits.lookup, cves) if x]
            add(f"Shodan links the server's address with {len(cves)} known flaws", "low" if shared else "medium", "shodan-cves", f"Shodan guesses from visible version numbers: {', '.join(sorted(cves, reverse=True)[:10])}. For {len(known)} of them attack code is public.{whose}",
                "This is a guess by version. If a flaw is really there, attackers find this server with one search.", "Compare the versions on the server with each CVE and install the updates.", ver=V.NEEDS_MANUAL.value, confidence="low", cve=sorted(cves, reverse=True)[:15])
        return f"{len(ports)} ports and {len(cves)} possible flaws stored for the server's address" + (" (shared address, not counted against the site)" if shared else "")

    async def archive():
        r = await _ask(c, CDX, url=f"{host}/*", output="json", fl="original", collapse="urlkey", filter="statuscode:200", limit="8000")
        rows = r.json() if r.status_code == 200 and r.text.strip() else []
        urls = [x[0] for x in rows[1:] if (urlparse(x[0]).hostname or "").lower() == host]
        assets.extend({"type": "historic_url", "value": u, "source": "web archive"} for u in urls)
        return f"{len(urls)} old addresses"

    try:
        for source, job in (("certificate logs", certificates), ("Shodan InternetDB", address), *([("web archive", archive)] if want_archive else [])):
            try:
                log.append({"source": source, "status": "ok", "detail": await job()})
            except Exception as e:  # noqa: BLE001 - one silent source must not stop the others, and is reported
                log.append({"source": source, "status": "failed", "detail": f"NOT CHECKED: {type(e).__name__}: {str(e)[:120]}"})
    finally:
        if own:
            await c.aclose()
    findings.append(by_hand(host, domain))
    return findings, assets, log


async def _resolve(host: str) -> str:
    got = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    return sorted((x[4][0] for x in got), key=lambda a: ":" in a)[0]


def documents(urls: list[str], host: str) -> Finding | None:
    """Documents a web archive remembers. Counted by kind and folder; file names are left out on purpose."""
    kinds, folders = Counter(), Counter()
    for p in {unquote(urlparse(u).path) for u in urls}:
        m = DOCS.search(p)
        if m and p != "/robots.txt":
            kinds[m[1].lower()] += 1
            folders[p.rsplit("/", 1)[0] + "/"] += 1
    if not kinds:
        return None
    tables = sum(n for k, n in kinds.items() if k in SHEETS)
    return Finding(title=f"Web archives remember {sum(kinds.values())} documents from this site", category="public-exposure", severity="medium" if tables else "info", asset=host, url=f"https://{host}/", source="aegis-leaks", rule_id="leak:archived-documents",
                   evidence="Kinds: " + ", ".join(f"{n} x {k}" for k, n in kinds.most_common()) + ". Folders: " + ", ".join(f"{f} ({n})" for f, n in folders.most_common(6)) + ". File names are not shown because they can contain names of people.",
                   confidence="medium", verification=V.NEEDS_MANUAL.value, cwe=["CWE-538"], impact="Lists, tables and copies that were public once can often still be downloaded from the archive, even after you delete them.",
                   remediation=f"Look through https://web.archive.org/web/*/{host}/* . If a document holds personal data, delete it from the site and ask the archive to remove it (info@archive.org, from an address of your site).")


def by_hand(host: str, domain: str) -> Finding:
    q = lambda s: "https://www.google.com/search?q=" + quote(s)  # noqa: E731
    links = [("documents and tables", q(f"site:{domain} (ext:xls OR ext:xlsx OR ext:csv OR ext:sql OR ext:bak OR ext:log)")), ("open folders", q(f'site:{domain} intitle:"index of"')), ("login and admin pages", q(f"site:{domain} (inurl:admin OR inurl:login OR inurl:backup)")),
             ("your site in public program code", "https://github.com/search?type=code&q=" + quote(f'"{domain}" password')), ("text dumps", q(f'"{domain}" (site:pastebin.com OR site:trello.com)')), ("leaked e-mail accounts of your domain (needs proof that it is yours)", "https://haveibeenpwned.com/DomainSearch")]
    return Finding(title="Leak searches only you can finish", category="public-exposure", severity="info", asset=host, url=f"https://{host}/", source="aegis-leaks", rule_id="leak:by-hand", confidence="high", verification=V.NEEDS_MANUAL.value,
                   evidence="MANUAL_REQUIRED. AEGIS may not search these places automatically. Open each link:\n" + "\n".join(f"- {n}: {u}" for n, u in links), impact="Passwords and lists of a site often lie in other places than the site itself.",
                   remediation="If you find a password or key, change it first and delete the copy afterwards.")
