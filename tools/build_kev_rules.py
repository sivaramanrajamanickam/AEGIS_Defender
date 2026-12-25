"""Build aegis/kev_rules.json.gz: the affected-version rules for every entry on CISA's KEV list.

Sources (public, no key): a GitHub mirror of NVD records (fkie-cad/nvd-json-data-feeds) for version ranges, and the official CVE records
(CVEProject/cvelistV5) for Microsoft's fixed Windows build numbers.
Usage: python tools/build_kev_rules.py [--cache DIR]      Fails (exit 1) rather than writing a pack with missing entries."""
from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import gzip
import json
import re
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
NVD = "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/CVE-{y}/CVE-{y}-{h}xx/{c}.json"
CVE5 = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{t}xxx/{c}.json"


def urls(cve: str) -> dict[str, str]:
    _, y, n = cve.split("-")
    return {"nvd": NVD.format(y=y, h=n[:-2], c=cve), "cve5": CVE5.format(y=y, t=n[:-3], c=cve)}


async def fetch(cves: list[str], cache: Path) -> list[str]:
    """Download what the cache lacks. Returns the list of records that could not be fetched."""
    missing = []
    sem = asyncio.Semaphore(20)
    async with httpx.AsyncClient(timeout=40) as c:
        async def one(kind, cve, url):
            p = cache / kind / f"{cve}.json"
            if p.exists():
                return
            async with sem:
                for k in range(4):
                    try:
                        r = await c.get(url)
                        if r.status_code == 200:
                            p.write_bytes(r.content)
                            return
                        if r.status_code == 404:
                            break
                    except httpx.HTTPError:
                        pass
                    await asyncio.sleep(2 * (k + 1))
            missing.append(f"{kind}:{cve}")
        for kind in ("nvd", "cve5"):
            (cache / kind).mkdir(parents=True, exist_ok=True)
        await asyncio.gather(*(one(k, cve, u) for cve in cves for k, u in urls(cve).items()))
    return missing


def nvd_rules(rec: dict) -> list[list]:
    out, seen = [], set()
    for conf in rec.get("configurations", []) or []:
        for node in conf.get("nodes", []) or []:
            for m in node.get("cpeMatch", []) or []:
                if not m.get("vulnerable"):
                    continue
                x = re.split(r"(?<!\\):", m["criteria"])                  # a ':' inside a name is escaped
                exact = "" if x[5] in ("*", "-") else x[5].replace("\\", "")
                if exact and x[6] != "*":
                    exact += " " + x[6]                                   # '-' = "the base release, without any update"
                row = [x[2], x[3], x[4], m.get("versionStartIncluding", ""), m.get("versionStartExcluding", ""), m.get("versionEndIncluding", ""), m.get("versionEndExcluding", ""), exact, "" if x[10] in ("*", "-") else x[10]]
                if tuple(row) not in seen:
                    seen.add(tuple(row))
                    out.append(row)
    return out


def windows_fixes(cve5: dict | None, rules: list[list]) -> dict[str, int]:
    """{build: first fixed revision}, from Microsoft's record and NVD's ranges. The higher number wins if they differ."""
    pairs = []
    for a in ((cve5 or {}).get("containers", {}).get("cna", {}).get("affected") or []):
        if "windows" in str(a.get("product", "")).lower():
            pairs += [v.get("lessThan", "") for v in a.get("versions", []) if v.get("status") == "affected"]
    pairs += [r[6] for r in rules if r[1] == "microsoft" and r[2].startswith("windows_")]
    out: dict[str, int] = {}
    for p in pairs:
        m = re.fullmatch(r"10\.0\.(\d{5})\.(\d+)", str(p))
        if m:
            out[m.group(1)] = max(out.get(m.group(1), 0), int(m.group(2)))
    return out


def exchange_fixes(cve5: dict | None) -> list[str]:
    out = set()
    for a in ((cve5 or {}).get("containers", {}).get("cna", {}).get("affected") or []):
        if "exchange server" in str(a.get("product", "")).lower():
            for v in a.get("versions", []):
                m = re.fullmatch(r"15\.(\d+)\.(\d+)\.(\d+)", str(v.get("lessThan", "")))
                if m:
                    out.add("15." + ".".join(str(int(x)) for x in m.groups()))
    return sorted(out)


def disputed(cve5: dict | None, rules: list[list]) -> list[list]:
    """Versions the maker's own record calls affected although NVD's ranges do not contain them. AEGIS then answers 'undecided', never 'safe'."""
    sys.path.insert(0, str(ROOT))
    from aegis import kev as k
    prods, out = {(r[1], r[2]) for r in rules}, []
    for a in ((cve5 or {}).get("containers", {}).get("cna", {}).get("affected") or []):
        key = next(((v, p) for v, p in prods if k._norm(p) == k._norm(a.get("product", "")) and k._norm(v).replace(" ", "") == k._norm(a.get("vendor", "")).replace(" ", "")), None)
        for v in a.get("versions", []) if key else []:
            ver = v.get("lessThanOrEqual") or (v.get("version") if not v.get("lessThan") else "")
            if v.get("status") == "affected" and re.fullmatch(r"\d+(\.\d+)*", str(ver)) and ver != "0" and k.judge([r for r in rules if (r[1], r[2]) == key], ver) == k.PATCHED:
                out.append([*key, ver])
    return out


def build(kev: list[dict], cache: Path) -> dict:
    cves, line, names, actions = {}, {}, {}, []
    for k in kev:
        c = k["cveID"].upper()
        nvd = json.loads((cache / "nvd" / f"{c}.json").read_text(encoding="utf-8"))
        p5 = cache / "cve5" / f"{c}.json"
        rules = nvd_rules(nvd)
        rec5 = json.loads(p5.read_text(encoding="utf-8")) if p5.exists() else None
        fixes = windows_fixes(rec5, rules)
        for r in rules:
            m = re.fullmatch(r"10\.0\.(\d{5})\.\d+", r[6])
            if m and r[2].startswith("windows_"):
                names.setdefault(m.group(1), set()).add(r[2])
        e = {"name": k.get("vulnerabilityName", ""), "added": k.get("dateAdded", ""), "ransomware": k.get("knownRansomwareCampaignUse") == "Known", "published": nvd["published"][:10], "rules": rules}
        act = k.get("requiredAction", "").strip()
        if act not in actions:
            actions.append(act)
        e["action"] = actions.index(act)
        dis = disputed(rec5, rules)
        if dis:
            e["disputed"] = dis
        links = [u for u in re.findall(r"https://[^\s;]+", k.get("notes", "")) if not re.search(r"cisa\.gov|nvd\.nist\.gov", u)]
        if links:
            e["link"] = links[0]
        if exchange_fixes(rec5):
            e["exchange"] = exchange_fixes(rec5)
        if fixes:
            e["win"] = fixes
            for b, u in fixes.items():
                line.setdefault(b, {})
                line[b][u] = min(line[b].get(u, "9999"), e["published"])
        cves[c] = e
    # dated revisions must rise with time; a point that breaks the order (a record published late) is dropped
    timeline = {}
    for b, pts in line.items():
        rows, top = [], 0
        for u, d in sorted(pts.items(), key=lambda x: (x[1], x[0])):
            if u >= top:
                rows.append([d, u])
                top = u
        timeline[b] = rows
    return {"generated": dt.date.today().isoformat(), "actions": actions, "windows_timeline": timeline, "windows_names": {b: sorted(n) for b, n in names.items()}, "cves": cves}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default="/tmp/kev-cache")                     # nosec B108 - public downloads only, path can be changed
    ap.add_argument("--out", default=str(ROOT / "aegis" / "kev_rules.json.gz"))
    a = ap.parse_args()
    kev = json.loads((ROOT / "data" / "kev_snapshot.json").read_text(encoding="utf-8"))["vulnerabilities"]
    missing = asyncio.run(fetch([k["cveID"].upper() for k in kev], Path(a.cache)))
    lost = [m for m in missing if m.startswith("nvd:")]
    if lost:
        print(f"ERROR: {len(lost)} NVD records could not be fetched, nothing written: {', '.join(lost[:10])}", file=sys.stderr)
        return 1
    data = build(kev, Path(a.cache))
    blob = json.dumps(data, separators=(",", ":"), sort_keys=True).encode()
    Path(a.out).write_bytes(gzip.compress(blob, 9, mtime=0))
    print(f"{len(data['cves'])} KEV entries, {sum(len(e['rules']) for e in data['cves'].values())} version rules, {len(gzip.compress(blob, 9)) // 1024} KB; {len(missing)} optional records missing")
    return 0


if __name__ == "__main__":
    sys.exit(main())
