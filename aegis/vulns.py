"""Software -> known CVE matching.

Sources (both free, no account needed; an NVD API key only makes it faster):
  * NVD (nvd.nist.gov)  - Windows applications and website software (Apache, nginx, PHP, WordPress, IIS...). We ask NVD
    "which CVEs apply to THIS exact product+version" via a CPE name; NVD evaluates the version ranges.
  * OSV.dev            - Linux distro packages (Debian / Ubuntu / Alpine), which correctly honours distro back-ported fixes.
Then CISA KEV + EPSS (aegis.intel) mark which ones are actively exploited / likely to be.

Honest limits: matching a Windows "DisplayName" to a CPE is a heuristic, so results are `likely`, never `confirmed`;
only products in SOFTWARE_MAP are matched (the rest are reported as not assessed); a distro may have patched a package
without changing the version, which is why Linux uses the distro-aware OSV data. Network failure => not_assessed, never "clean".
"""
from __future__ import annotations

import asyncio
import os
import re
import time
from dataclasses import dataclass

import httpx

from .models import Finding, Verification as V

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"

# DisplayName regex -> (cpe vendor, cpe product, friendly name)
SOFTWARE_MAP: list[tuple[str, str, str, str]] = [
    (r"^Google Chrome", "google", "chrome", "Google Chrome"),
    (r"^Mozilla Firefox", "mozilla", "firefox", "Mozilla Firefox"),
    (r"^Mozilla Thunderbird", "mozilla", "thunderbird", "Mozilla Thunderbird"),
    (r"^Microsoft Edge$|^Microsoft Edge ", "microsoft", "edge_chromium", "Microsoft Edge"),
    (r"^7-Zip", "7-zip", "7-zip", "7-Zip"),
    (r"^WinRAR", "rarlab", "winrar", "WinRAR"),
    (r"^Notepad\+\+", "notepad-plus-plus", "notepad\\+\\+", "Notepad++"),
    (r"^PuTTY", "putty", "putty", "PuTTY"),
    (r"^VLC media player", "videolan", "vlc_media_player", "VLC media player"),
    (r"^Git$|^Git version|^Git for Windows", "git-scm", "git", "Git"),
    (r"^Python \d", "python", "python", "Python"),
    (r"^Node\.js", "nodejs", "node.js", "Node.js"),
    (r"^WinSCP", "winscp", "winscp", "WinSCP"),
    (r"^FileZilla", "filezilla-project", "filezilla_client", "FileZilla"),
    (r"^TeamViewer", "teamviewer", "teamviewer", "TeamViewer"),
    (r"^AnyDesk", "anydesk", "anydesk", "AnyDesk"),
    (r"^Wireshark", "wireshark", "wireshark", "Wireshark"),
    (r"^OpenVPN", "openvpn", "openvpn", "OpenVPN"),
    (r"^Oracle VM VirtualBox|^VirtualBox", "oracle", "vm_virtualbox", "VirtualBox"),
    (r"^Docker Desktop", "docker", "docker_desktop", "Docker Desktop"),
    (r"^LibreOffice", "libreoffice", "libreoffice", "LibreOffice"),
    (r"^Microsoft Visual Studio Code", "microsoft", "visual_studio_code", "Visual Studio Code"),
    (r"^Zoom( Workplace| Meetings)?\b", "zoom", "zoom", "Zoom"),
]
_VER = re.compile(r"\d+(?:\.\d+){0,4}")


def clean_version(v: str | None) -> str | None:
    m = _VER.search(v or "")
    return m.group(0) if m else None


def cpe_for(vendor: str, product: str, version: str) -> str:
    return f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


def match_windows_software(software: list[dict]) -> tuple[list[dict], int]:
    """-> (matchable items [{name, friendly, version, cpe}], count not matchable)."""
    out, seen = [], set()
    for s in software or []:
        name, ver = str(s.get("name", "")), clean_version(s.get("version")) or clean_version(name)
        for rx, vendor, product, friendly in SOFTWARE_MAP:
            if re.search(rx, name, re.I) and ver:
                key = (product, ver)
                if key not in seen:
                    seen.add(key)
                    out.append({"name": name, "friendly": friendly, "version": ver, "cpe": cpe_for(vendor, product, ver)})
                break
    return out, max(0, len(software or []) - len(out))


from . import identify  # noqa: E402

WEB_PATTERNS = [
    (r"Apache/(\d+\.\d+\.\d+)", "apache", "http_server", "Apache HTTP Server"),
    (r"nginx/(\d+\.\d+\.\d+)", "nginx", "nginx", "nginx"),
    (r"PHP/(\d+\.\d+\.\d+)", "php", "php", "PHP"),
    (r"Microsoft-IIS/(\d+\.\d+)", "microsoft", "internet_information_services", "Microsoft IIS"),
    (r"WordPress (\d+\.\d+(?:\.\d+)?)", "wordpress", "wordpress", "WordPress"),
    (r"OpenSSL/(\d+\.\d+\.\d+[a-z]?)", "openssl", "openssl", "OpenSSL"),
    (r"Drupal (\d+(?:\.\d+){0,2})", "drupal", "drupal", "Drupal"),
    (r"Joomla! (\d+\.\d+(?:\.\d+)?)", "joomla", "joomla\\!", "Joomla"),
    (r"Tomcat/(\d+\.\d+\.\d+)", "apache", "tomcat", "Apache Tomcat"),
    (r"(?i)x-jenkins: (\d+(?:\.\d+)+)", "jenkins", "jenkins", "Jenkins"),
    (r"(?i)x-owa-version: (15\.\d+\.\d+\.\d+)", "microsoft", "exchange_server", "Microsoft Exchange Server"),
    (r"(?i)confluence version: (\d+(?:\.\d+)+)", "atlassian", "confluence_server", "Atlassian Confluence"),
    (r"(?i)teamcity version: (\d+(?:\.\d+)+)", "jetbrains", "teamcity", "JetBrains TeamCity"),
    (r"(?i)grafana version: (\d+(?:\.\d+)+)", "grafana", "grafana", "Grafana"),
    (r"(?i)GeoServer (\d+(?:\.\d+)+)", "osgeo", "geoserver", "GeoServer"),
    (r"LiteSpeed/(\d+\.\d+\.\d+)", "litespeedtech", "litespeed_web_server", "LiteSpeed"),
    *identify.PATTERNS,
    *identify.SERVICES,
]


def web_stack(texts: list[str]) -> list[dict]:
    out, seen = [], set()
    for t in texts:
        for rx, vendor, product, friendly in WEB_PATTERNS:
            for m in re.finditer(rx, t or ""):
                key = (product, m.group(1))
                if key not in seen:
                    seen.add(key)
                    out.append({"name": f"{friendly} {m.group(1)}", "friendly": friendly, "version": m.group(1), "cpe": cpe_for(vendor, product, m.group(1))})
    return out


# nmap files some makers under another name than NVD does
CPE_ALIAS = {("igor_sysoev", "nginx"): ("nginx", "nginx"), ("nginx", "nginx"): ("nginx", "nginx"), ("mysql", "mysql"): ("oracle", "mysql"), ("redislabs", "redis"): ("redis", "redis"),
             ("vsftpd", "vsftpd"): ("vsftpd_project", "vsftpd"), ("jetty", "jetty"): ("eclipse", "jetty"), ("mortbay", "jetty"): ("eclipse", "jetty"), ("elasticsearch", "elasticsearch"): ("elastic", "elasticsearch"),
             ("matt_johnston", "dropbear_ssh_server"): ("dropbear_ssh_project", "dropbear_ssh"), ("memcached", "memcached"): ("memcached", "memcached")}
_DISTRO = re.compile(r"(?i)ubuntu|debian|red ?hat|centos|rocky|almalinux|\.el\d|\+deb|suse|fedora")


def port_stack(assets: list[dict]) -> tuple[list[dict], list[str]]:
    """Programs behind open ports, as nmap read them -> (items with product and version, ports that hide their version)."""
    out, hidden = {}, []
    for a in assets:
        if a.get("type") != "port":
            continue
        where, text, items = a["value"].split("/")[0], a.get("version") or "", []
        for c in a.get("cpe") or []:
            m = re.match(r"cpe:/a:([^:]+):([^:]+):(\d[^:]*)", c)
            if m:
                vendor, product = CPE_ALIAS.get((m[1], m[2]), (m[1], m[2]))
                v = re.match(r"\d+(?:\.\d+)*(?:[a-z]$)?", m[3])[0]             # 7.2p2 -> 7.2: NVD keeps the 'p2' in another field
                items.append({"friendly": a.get("product") or product, "name": f"{a.get('product') or product} {m[3]}", "version": v, "cpe": cpe_for(vendor, product, v)})
        for it in items or web_stack([text]):
            x = out.setdefault(it["cpe"], {**it, "where": where, "service": a.get("service", ""), "distro": bool(_DISTRO.search(text)), "ports": []})
            x["ports"].append(where)
        if not items and not web_stack([text]):
            hidden.append(f"{where} ({a.get('service') or 'unknown service'})")
    return list(out.values()), hidden


# ---------------------------------------------------------------------------------------------------------------------------
@dataclass
class CVE:
    id: str
    score: float | None
    severity: str
    summary: str
    kev: bool = False
    fixed: bool | None = None      # OSV: a fixed version exists (updating resolves it); None = unknown


def _sev(score: float | None) -> str:
    if score is None:
        return "medium"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _bounded(cve: dict, vendor: str | None, product: str | None) -> bool:
    """True if NVD's configuration for this product names a specific version or a version range.
    CVEs listing the product with a bare '*' (any version) are real NVD data but are usually legacy/unscoped entries that
    would flood the report, so they are counted separately and not listed."""
    for conf in cve.get("configurations", []) or []:
        for node in conf.get("nodes", []) or []:
            for m in node.get("cpeMatch", []) or []:
                if not m.get("vulnerable", True):
                    continue
                parts = str(m.get("criteria", "")).split(":")
                if vendor and product and (len(parts) < 6 or parts[3] != vendor or parts[4] != product.replace("\\", "")):
                    continue
                if any(k in m for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")) or (len(parts) > 5 and parts[5] not in ("*", "-")):
                    return True
    return False


def parse_nvd(data: dict, vendor: str | None = None, product: str | None = None) -> tuple[list[CVE], int]:
    """-> (version-scoped CVEs, number of unscoped 'any version' CVEs skipped). With no vendor/product nothing is filtered."""
    out, unscoped = [], 0
    for v in data.get("vulnerabilities", []):
        c = v.get("cve", {})
        if vendor and not _bounded(c, vendor, product):
            unscoped += 1
            continue
        score = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            ms = c.get("metrics", {}).get(key)
            if ms:
                score = ms[0].get("cvssData", {}).get("baseScore")
                break
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        out.append(CVE(c.get("id", ""), score, _sev(score), desc[:200], bool(c.get("cisaExploitAdd"))))
    return out, unscoped


async def nvd_cves(client: httpx.AsyncClient, cpe: str, api_key: str | None, pause: float) -> tuple[list[CVE], int]:
    params = {"cpeName": cpe, "isVulnerable": "", "resultsPerPage": "500"}
    headers = {"apiKey": api_key} if api_key else {}
    for attempt in range(4):
        await asyncio.sleep(pause)
        r = await client.get(NVD, params=params, headers=headers)
        if r.status_code in (403, 429, 503):
            await asyncio.sleep(10 * (attempt + 1))
            continue
        if r.status_code == 404:
            return [], 0
        r.raise_for_status()
        p = cpe.split(":")
        return parse_nvd(r.json(), p[3], p[4])
    raise RuntimeError("NVD rate limit / unavailable after retries (set NVD_API_KEY for a higher limit)")


async def nvd_findings(items: list[dict], asset: str, url: str, limit: int = 40, client: httpx.AsyncClient | None = None) -> tuple[list[Finding], dict]:
    key = os.environ.get("NVD_API_KEY")
    pause = 0.8 if key else 6.5          # NVD public limit: 5 requests / 30 s without a key
    findings: list[Finding] = []
    stats = {"queried": 0, "failed": 0, "errors": []}
    own = client is None
    client = client or httpx.AsyncClient(timeout=30, headers={"User-Agent": "AEGIS-vuln-match"})
    try:
        for it in items[:limit]:
            stats["queried"] += 1
            try:
                cves, unscoped = await nvd_cves(client, it["cpe"], key, pause)
            except Exception as e:
                stats["failed"] += 1
                stats["errors"].append(f"{it['friendly']}: {type(e).__name__}: {str(e)[:80]}")
                continue
            if cves:
                f = _finding(it, cves, asset, it.get("where") or url, unscoped)
                if it.get("where"):
                    f.evidence = f"Open port {', '.join(it['ports'][:5])} is answered by {it['name']}. {f.evidence}"
                    if it.get("distro"):
                        f.verification, f.confidence = V.NEEDS_MANUAL.value, "low"
                        f.evidence += " The greeting also names a Linux distribution: these often repair flaws without raising the version number, so check the installed package before acting."
                findings.append(f)
    finally:
        if own:
            await client.aclose()
    stats["skipped_over_limit"] = max(0, len(items) - limit)
    return findings, stats


def _finding(it: dict, cves: list[CVE], asset: str, url: str, unscoped: int = 0) -> Finding:
    from . import exploits
    public = exploits.index()["cves"]
    cves = sorted(cves, key=lambda c: (not c.kev, c.id not in public, -(c.score or 0)))        # used by criminals first, then with ready-made code
    top = cves[0]
    nk = sum(c.kev for c in cves)
    sev = max((c.severity for c in cves), key=["low", "medium", "high", "critical"].index)
    if nk:
        sev = "critical" if sev in ("high", "critical") else "high"
    shown = ", ".join(f"{c.id} ({c.score if c.score is not None else 'n/a'}{', EXPLOITED' if c.kev else ''})" for c in cves[:6])
    return Finding(title=f"{it['name']} has {len(cves)} known vulnerabilities" + (f" ({nk} actively exploited)" if nk else ""), category="vulnerable-software",
                   severity=sev, asset=asset, url=url, source="aegis-vulns", rule_id=f"vuln:{it['cpe'].split(':')[4]}:{it['version']}",
                   evidence=f"{it['cpe']} -> {len(cves)} CVEs per NVD. Highest: {shown}. {top.summary}" + (f" ({unscoped} further NVD entries list this product for any version and are not shown.)" if unscoped else ""), cve=[c.id for c in cves[:15]], kev=bool(nk),
                   confidence="medium", verification=V.LIKELY.value, cwe=["CWE-1104"],
                   impact="Attackers can use these public flaws against this software unless it is patched or the flaw does not apply to how it is configured.",
                   remediation=f"Update {it['friendly']} to the latest supported release, then re-run the audit. Check each CVE's affected configuration (NVD page) before assuming exposure.")


# ---------------------------------------------------------------------------------------------------------------------------
def osv_ecosystem(os_info: dict) -> str | None:
    oid, vid = (os_info.get("id") or "").lower(), os_info.get("version_id") or ""
    if oid == "debian" and vid:
        return f"Debian:{vid.split('.')[0]}"
    if oid == "ubuntu" and vid:
        lts = vid in ("16.04", "18.04", "20.04", "22.04", "24.04", "26.04")
        return f"Ubuntu:{vid}" + (":LTS" if lts else "")
    if oid == "alpine" and vid:
        return "Alpine:v" + ".".join(vid.split(".")[:2])
    return None


def parse_osv_vuln(v: dict) -> CVE:
    ids = [v.get("id", "")] + list(v.get("aliases", []))
    cve = next((i for i in ids if i.startswith("CVE-")), v.get("id", ""))
    score = None
    ds = v.get("database_specific", {}) or {}
    sev = str(ds.get("severity", "")).lower()
    sev = sev if sev in ("low", "medium", "high", "critical") else "medium"
    fixed = any(e.get("fixed") for a in v.get("affected", []) or [] for r in a.get("ranges", []) or [] for e in r.get("events", []) or [])
    return CVE(cve, score, sev, (v.get("summary") or v.get("details") or "")[:200], fixed=fixed)


async def osv_findings(packages: list[dict], os_info: dict, asset: str, url: str, client: httpx.AsyncClient | None = None, max_details: int = 120) -> tuple[list[Finding], dict]:
    eco = osv_ecosystem(os_info)
    stats = {"ecosystem": eco, "packages": len(packages), "errors": []}
    if not eco:
        stats["errors"].append(f"distribution {os_info.get('id')} {os_info.get('version_id')} not supported for CVE matching yet (Debian/Ubuntu/Alpine are)")
        return [], stats
    own = client is None
    client = client or httpx.AsyncClient(timeout=60, headers={"User-Agent": "AEGIS-vuln-match"})
    findings: list[Finding] = []
    try:
        queries = [{"package": {"name": p.get("source") or p["name"], "ecosystem": eco}, "version": p.get("source_version") or p["version"]} for p in packages]
        hits: dict[tuple, list[str]] = {}
        for i in range(0, len(queries), 500):
            r = await client.post(OSV_BATCH, json={"queries": queries[i:i + 500]})
            r.raise_for_status()
            for q, res in zip(queries[i:i + 500], r.json().get("results", [])):
                ids = [v["id"] for v in res.get("vulns", [])]
                if ids:
                    hits[(q["package"]["name"], q["version"])] = ids
        details: dict[str, CVE] = {}
        # fetch advisory details round-robin per package so every package is sampled (kernel packages can have 1000+ ids)
        order, per_pkg = [], max(1, max_details // max(1, len(hits)))
        for ids in hits.values():
            order += ids[:per_pkg]
        todo = list(dict.fromkeys(order))[:max_details]
        sem = asyncio.Semaphore(8)

        async def one(vid):
            async with sem:
                try:
                    r = await client.get(OSV_VULN + vid)
                    if r.status_code == 200:
                        details[vid] = parse_osv_vuln(r.json())
                except httpx.HTTPError:
                    pass
        await asyncio.gather(*(one(v) for v in todo))
        unfixed_total = 0
        for (name, ver), ids in sorted(hits.items(), key=lambda kv: -len(kv[1])):
            known = [details[i] for i in ids if i in details]
            fixable = [c for c in known if c.fixed]
            unfixed_total += sum(1 for c in known if c.fixed is False)
            if not fixable:
                continue
            cves = sorted(fixable, key=lambda c: ["low", "medium", "high", "critical"].index(c.severity), reverse=True)
            note = f" (sampled {len(known)} of {len(ids)} advisories)" if len(known) < len(ids) else ""
            findings.append(Finding(title=f"Package {name} {ver}: a security update is available ({len(fixable)} advisories fixed in a newer version)", category="vulnerable-software",
                                    severity=cves[0].severity, asset=asset, url=url, source="aegis-vulns", rule_id=f"vuln:pkg:{name}:{ver}",
                                    evidence=f"{eco} (OSV): {', '.join(c.id for c in cves[:8])}{note}", cve=[c.id for c in cves if c.id.startswith('CVE-')][:15],
                                    confidence="high", verification=V.CONFIRMED.value, cwe=["CWE-1104"],
                                    impact="A newer package version fixes these published advisories; this host is still running the affected version.",
                                    remediation="Update packages: `sudo apt update && sudo apt upgrade` (Debian/Ubuntu) or `apk upgrade` (Alpine), then reboot if the kernel/libc changed."))
        findings.sort(key=lambda f: ["low", "medium", "high", "critical"].index(f.severity), reverse=True)
        findings = findings[:60]
        stats["unfixed_advisories_sampled"] = unfixed_total
        stats["advisory_hits"] = len(hits)
        stats["details_fetched"] = len(details)
    finally:
        if own:
            await client.aclose()
    return findings, stats


async def host_vulns(data: dict, offline_ok: bool = False) -> tuple[list[Finding], dict]:
    """Entry for host audits. Returns (findings, tool_summary-dict)."""
    host = data["meta"]["hostname"]
    url = f"host://{host}"
    kind = data["meta"].get("collector")
    try:
        if kind == "aegis-windows":
            items, unmatched = match_windows_software(data.get("software") or [])
            if not items:
                return [], {"tool": "aegis-vulns", "status": "ok", "detail": f"no recognised applications among {len(data.get('software') or [])} installed ({unmatched} not in the supported list)", "findings": 0}
            fs, st = await nvd_findings(items, host, url)
            bad = st["failed"]
            detail = f"{st['queried']} apps checked against NVD, {len(fs)} with known CVEs; {unmatched} other installed programs are not in AEGIS's supported list (not assessed)"
            if st["skipped_over_limit"]:
                detail += f"; {st['skipped_over_limit']} more apps skipped (limit)"
            if bad:
                detail += f"; {bad} lookups FAILED ({'; '.join(st['errors'][:2])})"
            return fs, {"tool": "aegis-vulns", "status": "ok" if bad < st["queried"] else "failed", "detail": detail, "findings": len(fs)}
        if kind == "aegis-linux":
            pk = data.get("packages") or []
            if not pk:
                return [], {"tool": "aegis-vulns", "status": "skipped", "detail": "no package list in the report (re-run the collector, version 2+)", "findings": 0}
            fs, st = await osv_findings(pk, data.get("os") or {}, host, url)
            if st["errors"]:
                return [], {"tool": "aegis-vulns", "status": "skipped", "detail": "; ".join(st["errors"]), "findings": 0}
            return fs, {"tool": "aegis-vulns", "status": "ok", "detail": f"{st['packages']} packages checked against OSV ({st['ecosystem']}); {st.get('advisory_hits', 0)} have advisories ({len(fs)} with a fix available; ~{st.get('unfixed_advisories_sampled', 0)} sampled advisories have no fix released yet and are not listed)", "findings": len(fs)}
    except Exception as e:
        return [], {"tool": "aegis-vulns", "status": "failed", "detail": f"{type(e).__name__}: {str(e)[:150]} - software was NOT checked for known CVEs (offline?)", "findings": 0}
    return [], {"tool": "aegis-vulns", "status": "skipped", "detail": "unsupported report type", "findings": 0}
