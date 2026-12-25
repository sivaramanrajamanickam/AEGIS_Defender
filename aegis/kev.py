"""Is anything on CISA's Known Exploited Vulnerabilities (KEV) list present here? Version matching for EVERY entry of the list.

Two different questions, never mixed up:
  * nuclei templates (run by the scanner) send a request to a website and look at the answer. They exist for about a third of the list.
  * this module compares a KNOWN product + version with the affected version ranges published by NVD (and, for Windows, Microsoft's fixed
    build numbers). That works for phones, routers, Office, Windows... but only if somebody tells AEGIS the product and version:
    the PC audit (automatic), software versions a website shows (automatic), or an inventory file (`aegis kev-check --inventory list.csv`).

A version match says "this version is on the affected list". It does not prove the flaw is reachable, so findings are `likely`, never `confirmed`.
When the data cannot decide, the answer is UNKNOWN and is reported as such: it is never counted as safe.

The rule pack `kev_rules.json.gz` is built by tools/build_kev_rules.py (daily GitHub job).
Rule row: [part, vendor, product, start_including, start_excluding, end_including, end_excluding, exact, target]; 'exact' is '' (any version),
a version, or 'version update'."""
from __future__ import annotations

import csv
import functools
import gzip
import io
import json
import re
from pathlib import Path

from .models import Finding, Verification as V

PACK = Path(__file__).with_name("kev_rules.json.gz")
AFFECTED, PATCHED, UNKNOWN = "affected", "patched", "unknown"

# Windows build -> names NVD uses for it. Client and server share build numbers.
WIN_CLIENT = {10240: "windows_10_1507", 10586: "windows_10_1511", 14393: "windows_10_1607", 15063: "windows_10_1703", 16299: "windows_10_1709", 17134: "windows_10_1803", 17763: "windows_10_1809",
              18362: "windows_10_1903", 18363: "windows_10_1909", 19041: "windows_10_2004", 19042: "windows_10_20h2", 19043: "windows_10_21h1", 19044: "windows_10_21h2", 19045: "windows_10_22h2",
              22000: "windows_11_21h2", 22621: "windows_11_22h2", 22631: "windows_11_23h2", 26100: "windows_11_24h2", 26200: "windows_11_25h2"}
WIN_CLIENT.update({1381: "windows_nt", 2195: "windows_2000", 2600: "windows_xp", 6002: "windows_vista", 7600: "windows_7", 7601: "windows_7", 9200: "windows_8", 9600: "windows_8.1"})
WIN_SERVER = {3790: "windows_server_2003", 6002: "windows_server_2008", 6003: "windows_server_2008", 7600: "windows_server_2008", 7601: "windows_server_2008", 9200: "windows_server_2012", 9600: "windows_server_2012",
              16299: "windows_server_1709", 17134: "windows_server_1803", 18362: "windows_server_1903", 18363: "windows_server_1909", 19041: "windows_server_2004", 19042: "windows_server_20h2",
              14393: "windows_server_2016", 17763: "windows_server_2019", 20348: "windows_server_2022", 25398: "windows_server_2022_23h2", 26100: "windows_server_2025"}
FULL_BUILDS = {b for b in (*WIN_CLIENT, *WIN_SERVER) if b >= 10240}      # Windows 10 and later: one revision number tells everything
# parts of Windows 10/11 that are patched by the same cumulative update
WIN_COMPONENTS = {"internet_explorer", "server_message_block", "xml_core_services"}


# ------------------------------------------------------------------------------------------------------------- versions
def vkey(v: str) -> tuple:
    """Sortable version. 2.4 == 2.4.0; 1.0.2 < 1.0.2k; 2.0-rc1 < 2.0; 8u202 > 8u51."""
    toks = re.findall(r"\d+|[a-z]+", str(v).lower())
    out = []
    for t in toks:
        if t.isdigit():
            out.append((1, int(t), ""))
        elif t in ("alpha", "beta", "rc", "pre", "preview", "dev", "milestone") and out:
            out.append((-1, 0, t))
        elif t not in ("v", "version"):
            out.append((1, -1, t) if t in ("update", "u", "build", "patch", "p", "sp") else (2, 0, t))
    while out and out[-1] == (1, 0, ""):
        out.pop()
    return tuple(out)


def vcmp(a: str, b: str) -> int:
    x, y = list(vkey(a)), list(vkey(b))
    n = max(len(x), len(y))
    x += [(0, 0, "")] * (n - len(x))
    y += [(0, 0, "")] * (n - len(y))
    norm = lambda t: (0, 0, "") if t == (1, 0, "") else t          # noqa: E731 - a missing part equals 0
    for p, q in zip(x, y):
        p, q = norm(p), norm(q)
        if p != q:
            return -1 if p < q else 1
    return 0


def _in_range(ver: str, r: list) -> bool:
    _, _, _, si, se, ei, ee, _, _ = r
    return not ((si and vcmp(ver, si) < 0) or (se and vcmp(ver, se) <= 0) or (ei and vcmp(ver, ei) > 0) or (ee and vcmp(ver, ee) >= 0))


# ------------------------------------------------------------------------------------------------------------- rule pack
@functools.lru_cache(maxsize=1)
def pack() -> dict:
    return json.loads(gzip.decompress(PACK.read_bytes()))


@functools.lru_cache(maxsize=1)
def _index() -> dict:
    idx: dict = {}
    for cve, e in pack()["cves"].items():
        for r in e["rules"]:
            idx.setdefault((r[1], r[2]), {}).setdefault(cve, []).append(r)
    return idx


@functools.lru_cache(maxsize=1)
def products() -> set:
    return set(_index())


OSES = {"android", "iphone_os", "ipados", "macos", "mac_os", "mac_os_x", "linux", "linux_kernel", "windows", "chrome_os", "visionos"}


def _year(v: str) -> bool:
    return bool(re.match(r"(19|20)\d\d(\D|$)", v))


def judge(rows: list, version: str | None, update: str = "", platform: str = "") -> str:
    """One CVE's rules for one product against one version."""
    rows = [r for r in rows if not (platform and r[8] in OSES and r[8] != platform)]      # e.g. a rule for Chrome on Android says nothing about Chrome on Windows
    if not rows:
        return PATCHED
    if not version:
        return UNKNOWN
    undecided = False
    for r in rows:
        exact = r[7]
        listed = next((x for x in r[3:8] if x), "")
        if listed and _year(listed) != _year(version):
            undecided = True                             # "Office 2016" against "16.0.17932": two numbering schemes, not comparable
            continue
        if any(r[3:7]):
            if _in_range(version, r):
                return AFFECTED
        elif not exact:
            undecided = True                             # listed with no version at all: the data cannot decide
        else:
            ver, _, upd = exact.partition(" ")
            if vcmp(version, ver) == 0:
                if upd == "-":
                    if not update:
                        return AFFECTED
                elif upd and upd.replace("_", "").lower() != update.replace("_", "").lower():
                    undecided = undecided or not update  # same version, but the affected update/patch level is not known here
                else:
                    return AFFECTED
    return UNKNOWN if undecided else PATCHED


def by_date(cve: str, last_update: str) -> str:
    """No usable version numbers, but the date of the last security update is known (old Windows, Android patch level). Updates of these systems are cumulative:
    one from well after the flaw became public contains the fix, one from before it does not. In between the answer stays open."""
    if not re.fullmatch(r"\d{4}-\d\d-\d\d", last_update or ""):
        return UNKNOWN
    day = pack()["cves"][cve]["published"]
    return PATCHED if last_update >= _plus(day, 35) else AFFECTED if last_update < _plus(day, -10) else UNKNOWN


DATED = {("google", "android")}                                    # systems whose security updates are cumulative and carry a date


def _dated(vendor: str, product: str) -> bool:
    return (vendor, product) in DATED or vendor == "qualcomm" or (vendor == "microsoft" and product.startswith("windows_"))


def match(vendor: str, product: str, version: str | None, update: str = "", platform: str = "", last_update: str = "") -> dict[str, str]:
    """-> {CVE: affected|patched|unknown} for every KEV entry that names this product."""
    out = {cve: judge(rows, version, update, platform) for cve, rows in _index().get((vendor, product), {}).items()}
    for cve, s in out.items():                                    # the maker's own record says this version is affected while NVD's range ends earlier: do not call it safe
        if s == PATCHED and version and [vendor, product, version] in pack()["cves"][cve].get("disputed", []):
            out[cve] = UNKNOWN
    if last_update and _dated(vendor, product):
        out = {c: by_date(c, last_update) if s == UNKNOWN else s for c, s in out.items()}
    if (vendor, product) == ("microsoft", "exchange_server") and version and re.match(r"15\.\d+\.\d+\.\d+$", version):
        for cve in out:
            out[cve] = _exchange(pack()["cves"][cve].get("exchange", []), version)
    return out


def _exchange(fixed: list[str], version: str) -> str:
    """Exchange is patched per cumulative update (CU): compare the last number only inside the same CU. A CU newer than every listed one is fixed, an older one is not."""
    t = lambda v: tuple(int(x) for x in v.split("."))              # noqa: E731
    v = t(version)
    same = [t(f) for f in fixed if t(f)[:2] == v[:2]]
    if not same:
        return UNKNOWN
    cu = [f for f in same if f[:3] == v[:3]]
    if cu:
        return AFFECTED if v < max(cu) else PATCHED
    return PATCHED if v > max(same) else AFFECTED if v < min(same) else UNKNOWN


# ------------------------------------------------------------------------------------------------------------- Windows
def match_windows(build: int, ubr: int | None, server: bool = False, last_update: str = "") -> dict[str, str]:
    """Windows 10/11/Server 2016+ get cumulative updates, so one number (the build revision, UBR) says which fixes are present.
    1. Microsoft's fixed build for that CVE and that Windows version, when published.
    2. Otherwise the CVE's date against dated revisions of the same build: a revision published clearly later contains the fix,
       a revision older than one that already existed on that day does not. Anything in between stays unknown."""
    p = pack()
    listed = [n for n in p["windows_names"].get(str(build), []) if n.startswith("windows_server") == server]
    name = (WIN_SERVER if server else WIN_CLIENT).get(build) or (listed[0] if listed else None)
    if not name:
        return {}
    line = p["windows_timeline"].get(str(build), [])
    out = {}
    names = {name} | WIN_COMPONENTS
    for cve, e in p["cves"].items():
        rows = [r for r in e["rules"] if r[1] == "microsoft" and r[2] in names]
        if not any(r[2] == name for r in rows):
            continue
        fixed = e.get("win", {}).get(str(build))
        if ubr is None or build not in FULL_BUILDS:
            old = judge([[*r[:7], "", ""] for r in rows if r[2] == name and any(re.match(r"6\.\d\.\d{4}\.", x) for x in r[3:7])], f"6.{ {6002: 0, 6003: 0, 7600: 1, 7601: 1, 9200: 2, 9600: 3}.get(build, 9)}.{build}.{ubr}") if ubr else UNKNOWN
            dated = by_date(cve, last_update)
            out[cve] = dated if dated != UNKNOWN else old if any(re.match(r"6\.\d\.\d{4}\.", x) for r in rows if r[2] == name for x in r[3:7]) else UNKNOWN
        elif fixed is not None:
            out[cve] = AFFECTED if ubr < fixed else PATCHED
        else:
            day = e["published"]
            older = [u for d, u in line if d <= day]
            later = [u for d, u in line if d >= _plus(day, 35)]
            if older and ubr < max(older):
                out[cve] = AFFECTED
            elif later and ubr >= min(later):
                out[cve] = PATCHED
            else:
                out[cve] = by_date(cve, last_update)
    return out


def _plus(day: str, n: int) -> str:
    import datetime as dt
    return (dt.date.fromisoformat(day) + dt.timedelta(days=n)).isoformat()


# ------------------------------------------------------------------------------------------------------------- naming
# Windows "installed programs" name -> (vendor, product). Only names that identify the product without guessing.
APPS = [
    (r"^Google Chrome\b", "google", "chrome"), (r"^Microsoft Edge\b(?!.*(Update|WebView))", "microsoft", "edge_chromium"), (r"^Mozilla Firefox\b", "mozilla", "firefox"), (r"^Mozilla Thunderbird\b", "mozilla", "thunderbird"),
    (r"^Adobe Flash Player\b", "adobe", "flash_player"), (r"^Adobe Acrobat Reader\b.*(DC)?", "adobe", "acrobat_reader_dc"), (r"^Adobe Reader\b", "adobe", "acrobat_reader"), (r"^Adobe Acrobat\b(?! Reader)", "adobe", "acrobat_dc"),
    (r"^Adobe AIR\b", "adobe", "air"), (r"^Adobe ColdFusion\b", "adobe", "coldfusion"), (r"^WinRAR\b", "rarlab", "winrar"), (r"^7-Zip\b", "7-zip", "7-zip"), (r"^TeamViewer\b", "teamviewer", "teamviewer"),
    (r"^Notepad\+\+", "notepad-plus-plus", "notepad\\+\\+"), (r"^Microsoft Silverlight\b", "microsoft", "silverlight"), (r"^Plex Media Server\b", "plex", "media_server"), (r"^PaperCut MF\b", "papercut", "papercut_mf"), (r"^PaperCut NG\b", "papercut", "papercut_ng"),
    (r"^Trend Micro Apex One\b", "trendmicro", "apex_one"), (r"^Trend Micro OfficeScan\b", "trendmicro", "officescan"), (r"^ScreenConnect\b(?! Client)", "connectwise", "screenconnect"), (r"^Veeam Backup & Replication\b", "veeam", "veeam_backup_\\&_replication"),
    (r"^(Wing FTP Server)\b", "wftpserver", "wing_ftp_server"), (r"^Serv-U\b", "solarwinds", "serv-u"), (r"^SolarWinds Web Help Desk\b", "solarwinds", "web_help_desk"), (r"^CrushFTP\b", "crushftp", "crushftp"), (r"^Jenkins\b", "jenkins", "jenkins"),
    (r"^TeamCity\b", "jetbrains", "teamcity"), (r"^Splunk Enterprise\b", "splunk", "splunk"), (r"^VMware Tools\b", "vmware", "tools"), (r"^VMware Fusion\b", "vmware", "fusion"), (r"^Cisco AnyConnect Secure Mobility Client\b", "cisco", "anyconnect_secure_mobility_client"),
    (r"^WhatsApp\b", "whatsapp", "whatsapp"), (r"^Python \d", "python", "python"), (r"^Node\.js\b", "nodejs", "node.js"), (r"^Git\b(?! ?(Hub|Lab|Extensions))", "git-scm", "git"), (r"^FortiClient EMS\b", "fortinet", "forticlientems"),
    (r"^(GIGABYTE )?App ?Center\b", "gigabyte", "app_center"), (r"^AORUS (GRAPHICS )?ENGINE\b", "gigabyte", "aorus_graphics_engine"), (r"^(Microsoft )?Visual Studio .*2022\b", "microsoft", "visual_studio_2022"),
    (r"^(MySQL Server)\b", "oracle", "mysql"), (r"^Exim\b", "exim", "exim"), (r"^Apache Tomcat\b", "apache", "tomcat"), (r"^ActiveMQ\b", "apache", "activemq"),
    (r"^Microsoft (Office|365)\b(?!.*(Viewer|Compatibility|Tools|Web|Proofing|MUI|Runtime))", "microsoft", "office"), (r"^Trillian\b", "trillian", "trillian"),
]
JAVA = re.compile(r"^Java(?:\(TM\))? (?:SE (?:Runtime Environment|Development Kit) )?(\d+) Update (\d+)", re.I)


def windows_products(software: list[dict]) -> list[dict]:
    """Installed programs -> [{name, vendor, product, version, update}] for products that appear on the KEV list."""
    known, out, seen = products(), [], set()
    for s in software or []:
        name = str(s.get("name") or "").strip()
        ver = re.search(r"\d+(?:\.\d+)+|\d+", str(s.get("version") or ""))
        ver = ver.group(0) if ver else None
        j = JAVA.match(name)
        if j:
            hit = ("oracle", "jre", f"1.{j.group(1)}.0", f"update{j.group(2)}")
        else:
            row = next(((v, p) for rx, v, p in APPS if re.search(rx, name, re.I)), None)
            hit = (*row, ver, "") if row else None
        if hit and (hit[0], hit[1]) in known and hit not in seen:
            seen.add(hit)
            out.append({"name": name, "vendor": hit[0], "product": hit[1], "version": hit[2], "update": hit[3]})
    return out


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(s).lower().replace("\\", "")).strip()


INV_ALIASES = {("apple", "ios"): ("apple", "iphone_os"), ("apple", "iphone"): ("apple", "iphone_os"), ("apple", "ipad"): ("apple", "ipados"), ("cisco", "asa"): ("cisco", "adaptive_security_appliance_software"),
               ("cisco", "ftd"): ("cisco", "secure_firewall_threat_defense"), ("cisco", "fmc"): ("cisco", "secure_firewall_management_center"), ("citrix", "adc"): ("citrix", "netscaler_application_delivery_controller"),
               ("citrix", "gateway"): ("citrix", "netscaler_gateway"), ("paloaltonetworks", "pan os"): ("paloaltonetworks", "pan-os"), ("apache", "httpd"): ("apache", "http_server"), ("microsoft", "edge legacy"): ("microsoft", "edge"), ("microsoft", "edge"): ("microsoft", "edge_chromium"),
               ("microsoft", "exchange"): ("microsoft", "exchange_server"), ("microsoft", "sharepoint"): ("microsoft", "sharepoint_server"), ("vmware", "vcenter"): ("vmware", "vcenter_server"), ("oracle", "weblogic"): ("oracle", "weblogic_server"),
               ("atlassian", "confluence"): ("atlassian", "confluence_server"), ("linux", "kernel"): ("linux", "linux_kernel"), ("adobe", "reader"): ("adobe", "acrobat_reader"), ("adobe", "acrobat reader dc"): ("adobe", "acrobat_reader_dc"), ("adobe", "acrobat reader"): ("adobe", "acrobat_reader")}


@functools.lru_cache(maxsize=1)
def _names() -> dict:
    out: dict = {}
    for k in products():
        out.setdefault(_norm(k[1]), []).append(k)
    return out


def _loose(s: str) -> str:
    """Like _norm, but keeps a plus sign: 'DS-2105 Pro' and 'DS-2105 Pro+' are two devices."""
    return _norm(str(s).replace("+", " plus "))


def resolve(vendor: str, product: str) -> tuple | None:
    """A person's words ('Fortinet', 'FortiOS') -> the names used on the list. Exact after normalising, otherwise nothing: no fuzzy guesses."""
    v, p = _norm(vendor).replace(" ", ""), _norm(product)
    if (v, p) in INV_ALIASES:
        return INV_ALIASES[(v, p)]
    mine = lambda ks: [k for k in ks if not v or _norm(k[0]).replace(" ", "") == v]      # noqa: E731
    hits = mine(_names().get(p, []))
    if not hits:                                                      # router/camera firmware is listed as '<model>_firmware'
        hits = mine(_names().get(p + " firmware", []))
    if len(hits) > 1:
        hits = [k for k in hits if _loose(k[1]).removesuffix(" firmware") == _loose(product).removesuffix(" firmware")]
    return hits[0] if len(hits) == 1 else None


# ------------------------------------------------------------------------------------------------------------- what to do
def fixed_version(cve: str, vendor: str, product: str, version: str | None) -> str:
    """The first version of the same product line that is off the affected list, in words. '' when the data names none."""
    e = pack()["cves"][cve]
    if (vendor, product) == ("microsoft", "exchange_server") and version:
        t = [f for f in e.get("exchange", []) if f.rsplit(".", 1)[0] == version.rsplit(".", 1)[0]] or e.get("exchange", [])[-1:]
        return f"{t[-1]} or newer" if t else ""
    rows = [r for r in _index().get((vendor, product), {}).get(cve, [])]
    hit = [r for r in rows if version and any(r[3:7]) and _in_range(version, r)] or [r for r in rows if any(r[5:7])]
    for r in hit:
        if r[6]:
            return f"{r[6]} or newer"
    for r in hit:
        if r[5]:
            return f"any version newer than {r[5]}"
    ex = [r[7].partition(" ")[0] for r in rows if r[7]]
    return "a version newer than " + functools.reduce(lambda a, b: a if vcmp(a, b) >= 0 else b, ex) if ex else ""


def _all_fixed(cves: list[str], key: tuple, version: str | None) -> str:
    """The lowest version that repairs every listed flaw of this product at once, when each one names a fixed version."""
    v = [m.group(1) if m else "" for m in (re.match(r"(\S+) or newer$", fixed_version(c, *key, version)) for c in cves) if m or key[0]]
    known = [x for x in v if x]
    if len(known) < 2 or len({_year(x) for x in known}) > 1:
        return ""
    top = functools.reduce(lambda a, b: a if vcmp(a, b) >= 0 else b, known)
    return f" (lowest version that fixes all of them: {top})" if len(known) == len(v) else f" (at least {top})"


def advice(cve: str, vendor: str = "", product: str = "", version: str | None = None, build: int | None = None) -> str:
    """One line per flaw: the version that fixes it, CISA's instruction and the maker's page. Every entry on the list has at least CISA's instruction."""
    p = pack()
    e = p["cves"][cve]
    act = p["actions"][e["action"]]
    if build:
        u = e.get("win", {}).get(str(build))
        fix = f"install the Windows update that brings build {build}.{u} or newer" if u else f"install a Windows cumulative update from after {_plus(e['published'], 35)}"
    else:
        f = fixed_version(cve, vendor, product, version)
        fix = f"update to {f}" if f else "no fixed version is published in the public data"
    if "end-of-life" in act or "disconnect" in act.lower():
        fix = "the maker no longer repairs this product: disconnect it and replace it" + (f" (last known fix: {fix})" if f"update to" in fix else "")
    short = re.sub(r"\s+", " ", act)
    short = "Apply the maker's instructions; if none exist, stop using the product." if "BOD 26-04" in short else short
    return f"{cve}: {fix}. CISA says: {short}" + (f" Maker's page: {e['link']}" if e.get("link") else f" Details: https://nvd.nist.gov/vuln/detail/{cve}")


# ------------------------------------------------------------------------------------------------------------- findings
def _finding(host: str, url: str, name: str, version: str, res: dict[str, str], source: str, key: tuple = ("", ""), build: int | None = None) -> list[Finding]:
    cves = pack()["cves"]
    bad = sorted((c for c, s in res.items() if s == AFFECTED), key=lambda c: (not cves[c]["ransomware"], cves[c]["added"]), reverse=False)
    unk = [c for c, s in res.items() if s == UNKNOWN]
    out = []
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    if bad:
        ransom = [c for c in bad if cves[c]["ransomware"]]
        out.append(Finding(title=f"{name} {version} is on the affected list of {len(bad)} actively exploited flaw{'s' if len(bad) > 1 else ''}", category="known-vulnerability",
                           severity="critical" if ransom else "high", asset=host, url=url, source=source, rule_id=f"kev-version:{slug}", cve=bad, kev=True, confidence="medium", verification=V.LIKELY.value, cwe=["CWE-1104"],
                           evidence=f"Installed version {version}. CISA lists as exploited: " + ", ".join(f"{c} ({cves[c]['name'][:60]})" for c in bad[:6]) + (f" and {len(bad) - 6} more" if len(bad) > 6 else "") + ". Matched by version only; the flaw itself was not triggered.",
                           impact="Criminals are using these flaws right now." + (f" {len(ransom)} of them are used in ransomware attacks." if ransom else ""),
                           remediation=f"Update {name} to the newest version{_all_fixed(bad, key, version)}, then run this check again. If the maker no longer supports it, remove it or take it off the network.\n" + "\n".join(advice(c, *key, version, build) for c in bad)))
    blank = [c for c in unk if key[0] and not any(any(r[3:8]) for r in _index().get(key, {}).get(c, [])) and not _dated(*key)]
    if blank:
        unk = [c for c in unk if c not in blank]
        out.append(Finding(title=f"{name} is listed as exploited without any safe version ({len(blank)} flaw{'s' if len(blank) > 1 else ''})", category="known-vulnerability", severity="high", asset=host, url=url, source=source,
                           rule_id=f"kev-listed:{slug}", cve=blank, kev=True, confidence="low", verification=V.NEEDS_MANUAL.value, cwe=["CWE-1104"],
                           evidence=f"{name} {version or ''} is named by CISA for {', '.join(blank[:8])}, and the public records name no version that is safe. Treat it as affected until the maker says otherwise.",
                           impact="Criminals are using these flaws right now.", remediation="\n".join(advice(c, *key, version, build) for c in blank)))
    if unk:
        out.append(Finding(title=f"{name}: {len(unk)} actively exploited flaw{'s' if len(unk) > 1 else ''} could not be decided from the version", category="known-vulnerability", severity="info", asset=host, url=url, source=source,
                           rule_id=f"kev-undecided:{slug}", cve=unk[:60], confidence="low", verification=V.NEEDS_MANUAL.value,
                           evidence=f"{name} {version or '(version not readable)'} is a listed product, but the public data gives no usable version range for: {', '.join(unk[:8])}{' ...' if len(unk) > 8 else ''}",
                           impact="These are neither found nor ruled out.", remediation="Install every update offered by the maker; that is what fixes them. For old Windows and Android, tell AEGIS the date of the last security update (column last_update).\n" + "\n".join(advice(c, *key, version, build) for c in unk[:60])))
    return out


def tally(results: list[dict[str, str]]) -> dict:
    """Every KEV entry gets exactly one state: affected > unknown > patched > product not seen."""
    state: dict[str, str] = {}
    for res in results:
        for c, s in res.items():
            if s == AFFECTED or (s == UNKNOWN and state.get(c) != AFFECTED) or c not in state:
                state[c] = s
    n = len(pack()["cves"])
    count = lambda s: sum(1 for x in state.values() if x == s)      # noqa: E731
    return {"total": n, AFFECTED: count(AFFECTED), PATCHED: count(PATCHED), UNKNOWN: count(UNKNOWN), "product_not_seen": n - len(state)}


def summary_line(t: dict) -> str:
    return (f"{t['total']} CISA-listed flaws checked by version: {t[AFFECTED]} affect this computer or list, {t[PATCHED]} already patched, {t[UNKNOWN]} undecided, "
            f"{t['product_not_seen']} belong to products not seen here (not proof they are absent elsewhere)")


def host_findings(data: dict) -> tuple[list[Finding], dict]:
    """KEV check of a PC audit report. Returns (findings, tool-summary)."""
    host = data["meta"]["hostname"]
    url = f"host://{host}"
    fs: list[Finding] = []
    results = []
    if data["meta"].get("collector") == "aegis-windows":
        osd = data.get("os") or {}
        build, ubr = int(osd.get("build") or 0), osd.get("ubr")
        res = match_windows(build, int(ubr) if ubr not in (None, "") else None, "server" in str(osd.get("caption", "")).lower(), str((data.get("updates") or {}).get("last_hotfix") or ""))
        if res:
            results.append(res)
            fs += _finding(host, url, str(osd.get("caption") or "Windows").replace("Microsoft ", ""), f"build {build}.{ubr}", res, "aegis-kev", build=build)
        note = "" if res else f"; Windows build {build} is not in the table, so Windows itself was not checked"
        for eng, prod in (("engine_version", "malware_protection_engine"), ("product_version", "defender_antimalware_platform")):
            ver = (data.get("defender") or {}).get(eng)
            if ver:
                r = match("microsoft", prod, ver)
                results.append(r)
                fs += _finding(host, url, "Microsoft Defender " + ("engine" if eng.startswith("engine") else "platform"), ver, r, "aegis-kev", ("microsoft", prod))
        for it in windows_products(data.get("software") or []):
            r = match(it["vendor"], it["product"], it["version"], it["update"], "windows")
            results.append(r)
            fs += _finding(host, url, it["name"], it["version"] or "", r, "aegis-kev", (it["vendor"], it["product"]))
    else:
        # Linux distributions fix flaws without raising the version number, so an upstream range would raise false alarms: the distribution-aware OSV check decides there.
        return [], {"tool": "aegis-kev", "status": "ok", "detail": "Linux packages are compared with the distribution's own advisories (OSV) and marked when CISA lists the flaw; upstream version ranges are not used", "findings": 0}
    return fs, {"tool": "aegis-kev", "status": "ok", "detail": summary_line(tally(results)) + note, "findings": len(fs)}


def inventory_findings(text: str, owner: str = "inventory") -> tuple[list[Finding], dict, list[str]]:
    """CSV with columns vendor, product, version (optional: name, update, platform, last_update = date of the last security update, YYYY-MM-DD). For phones, routers, firewalls, servers: anything AEGIS cannot log in to."""
    rows = list(csv.DictReader(io.StringIO(text.lstrip("\ufeff"))))
    if not rows or not {"vendor", "product", "version"} <= {str(k).strip().lower() for k in rows[0]}:
        raise ValueError("the inventory needs a header line with: vendor,product,version")
    fs, results, unresolved = [], [], []
    for raw in rows:
        row = {str(k).strip().lower(): str(v or "").strip() for k, v in raw.items() if k}
        label = row.get("name") or f"{row['vendor']} {row['product']}"
        m = re.fullmatch(r"(?:10\.0|6\.\d|5\.\d)\.(\d{4,5})(?:\.(\d+))?", row["version"])
        key, build = None, None
        if m and "windows" in row["product"].lower():
            build = int(m.group(1))
            res = match_windows(build, int(m.group(2)) if m.group(2) else None, "server" in row["product"].lower(), row.get("last_update", ""))
        else:
            key = resolve(row["vendor"], row["product"])
            res = match(*key, row["version"] or None, row.get("update", ""), row.get("platform", ""), row.get("last_update", "")) if key else None
        if res is None or not res:
            unresolved.append(f"{row['vendor']} {row['product']}".strip())
            continue
        results.append(res)
        fs += _finding(owner, f"host://{owner}", label, row["version"], res, "aegis-kev", key or ("", ""), build)
    return fs, tally(results), unresolved
