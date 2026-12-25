"""Live threat intelligence: keeps AEGIS aware of what attackers are exploiting NOW.

Sources (all free, public):
  * CISA KEV - vulnerabilities confirmed exploited in the wild (updated several times a week)
  * FIRST EPSS - probability of exploitation in the next 30 days
  * Nuclei community templates, Semgrep registry rules, Trivy DB - refreshed by `aegis update`
    and automatically at the start of every GitHub Actions assessment.
KEV snapshot is cached so scans still work offline; failures are returned, never hidden.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import httpx

from .models import Finding, Verification

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
DATA_DIR = Path(os.environ.get("AEGIS_DATA", Path.home() / ".aegis"))
BUNDLED = Path(__file__).resolve().parent.parent / "data" / "kev_snapshot.json"   # refreshed weekly by GitHub Actions


def _snapshot_paths():
    return [DATA_DIR / "kev_snapshot.json", BUNDLED]


async def load_kev() -> tuple[list[dict], str]:
    """Fresh from CISA if reachable, else the newest local snapshot. Returns (entries, source description)."""
    try:
        async with httpx.AsyncClient(timeout=20) as c:
            r = await c.get(KEV_URL)
            r.raise_for_status()
            data = r.json()
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        (DATA_DIR / "kev_snapshot.json").write_text(json.dumps(data))
        return data.get("vulnerabilities", []), f"live ({data.get('dateReleased', '?')[:10]})"
    except Exception as e:
        for p in _snapshot_paths():
            if p.exists():
                try:
                    data = json.loads(p.read_text())
                    return data.get("vulnerabilities", []), f"snapshot {p.name} ({data.get('dateReleased', '?')[:10]}) - live fetch failed: {type(e).__name__}"
                except Exception:
                    continue
        return [], f"unavailable: {type(e).__name__}"


# ---- technology -> KEV matching ---------------------------------------------------------
ALIASES = {"apache": ["apache http server", "apache httpd"], "nginx": ["nginx"], "php": ["php"], "wordpress": ["wordpress"],
           "jquery": ["jquery"], "microsoft-iis": ["iis"], "iis": ["iis"], "openssl": ["openssl"], "tomcat": ["tomcat"],
           "spring": ["spring"], "drupal": ["drupal"], "joomla": ["joomla"], "lodash": ["lodash"], "bootstrap": ["bootstrap"],
           "angularjs": ["angularjs"], "express": ["express"], "laravel": ["laravel"], "magento": ["magento"]}


def tech_tokens(assets: list[dict], findings: list[Finding]) -> dict[str, str]:
    """token -> evidence string (what we saw)."""
    out: dict[str, str] = {}
    texts = []
    for a in assets:
        if a.get("type") == "http_service":
            texts += [str(t) for t in a.get("tech", [])] + [str(a.get("server", ""))]
    texts += [f.evidence for f in findings if f.rule_id.startswith(("disc:", "lib:"))]
    texts += [f.title for f in findings if f.rule_id.startswith("lib:")]
    for t in texts:
        low = t.lower()
        for token in ALIASES:
            if re.search(rf"\b{re.escape(token)}\b", low):
                out.setdefault(token, t.strip()[:120])
    return out


DISTRO = re.compile(r"(?i)ubuntu|debian|red ?hat|centos|rocky|almalinux|\.el\d|\+deb|suse|fedora")


def kev_stack_findings(assets, findings, kev: list[dict], asset: str, recent_days: int = 365, per_tech: int = 5) -> list[Finding]:
    """Flag KEV entries (recently added) for products the target appears to run.
    Version is usually unknown, so these are 'needs manual verification', never 'confirmed'."""
    out: list[Finding] = []
    from . import kev as kevmod
    from .vulns import web_stack
    texts = [str(t) for a in assets if a.get("type") == "http_service" for t in list(a.get("tech", [])) + [a.get("server", "")]] + [f.evidence for f in findings if f.rule_id.startswith("disc:")]
    texts += [f"{a.get('version', '')}" for a in assets if a.get("type") == "port" and a.get("version")]          # services that are not websites (nmap reads their greeting)
    versioned = set()
    for it in web_stack(texts):                              # version visible: compare it with the affected ranges instead of guessing
        _, _, _, vendor, product = it["cpe"].split(":")[:5]
        res = kevmod.match(vendor, product, it["version"])
        if res or (vendor, product) not in kevmod.products():
            versioned.add(it["friendly"].lower())
            fs = kevmod._finding(asset, asset, it["friendly"], it["version"], res, "aegis-intel", (vendor, product))
            if DISTRO.search(" ".join(t for t in texts if it["version"] in t)):       # Ubuntu, Red Hat... repair the flaw but keep the old number
                for f in fs:
                    f.verification, f.confidence = Verification.NEEDS_MANUAL.value, "low"
                    f.evidence += " The page also names a Linux distribution: these often repair flaws without raising the version number, so check the installed package before acting."
            out += fs
    from . import identify
    for f in identify.erlang_ssh(texts, asset):
        out.append(f)
    for _, _, vendor, product, name in identify.NAMED:
        if any(name + identify.HIDDEN in t for t in texts):
            versioned.add(name.lower())
            res = {c: kevmod.UNKNOWN for c in kevmod.match(vendor, product, None)}
            for f in kevmod._finding(asset, asset, name, "", res, "aegis-intel", (vendor, product)):
                f.rule_id, f.severity, f.category = f"kev-unversioned:{vendor}-{product}", "medium", "known-vulnerability"
                f.title = f"{name} is in use and hides its version: compare it with {len(res)} actively exploited flaw{'s' if len(res) != 1 else ''}"
                f.cve, f.kev = sorted(res, reverse=True), True
                f.remediation = f"Look up the version in the product's own About or status page and compare it with this list, newest first:\n" + "\n".join(kevmod.advice(c, vendor, product) for c in f.cve[:40])
                out.append(f)
                break
    cutoff = (dt.date.today() - dt.timedelta(days=recent_days)).isoformat()
    for token, seen in tech_tokens(assets, findings).items():
        names = ALIASES[token]
        if any(n in v or v in n for n in names for v in versioned) or any(token in v for v in versioned):
            continue
        hits = [k for k in kev if any(n in (k.get("vendorProject", "") + " " + k.get("product", "")).lower() for n in names)
                and k.get("dateAdded", "") >= cutoff]
        hits.sort(key=lambda k: k.get("dateAdded", ""), reverse=True)
        for k in hits[:per_tech]:
            out.append(Finding(
                title=f"{k['vendorProject']} {k['product']}: {k['vulnerabilityName']} (actively exploited)", category="known-vulnerability",
                severity="high", asset=asset, url=asset, source="aegis-intel", rule_id=f"kev:{k['cveID']}", cve=[k["cveID"]], kev=True,
                evidence=f"Detected technology: {seen}. CISA KEV added {k.get('dateAdded')}. Version not verified.",
                description=k.get("shortDescription", ""), remediation=k.get("requiredAction", ""),
                confidence="low", verification=Verification.NEEDS_MANUAL.value,
                impact="Attackers are exploiting this product family in the wild; if the installed version is affected, compromise is likely."))
    return out


# ---- enrichment ----------------------------------------------------------------------------
async def enrich(findings, kev: list[dict] | None = None) -> dict:
    cves = sorted({c for f in findings for c in f.cve})
    status = {"cves": len(cves), "kev": "skipped", "epss": "skipped"}
    if not cves:
        return status
    if kev is None:
        kev, status["kev_source"] = await load_kev()
    kev_ids = {k["cveID"] for k in kev}
    for f in findings:
        f.kev = f.kev or any(x in kev_ids for x in f.cve)
    status["kev"] = "ok" if kev else "failed"
    try:
        async with httpx.AsyncClient(timeout=20) as c:
            for i in range(0, len(cves), 50):
                r = (await c.get(EPSS_URL, params={"cve": ",".join(cves[i:i + 50])})).json().get("data", [])
                m = {d["cve"]: float(d["epss"]) for d in r}
                for f in findings:
                    vals = [m[x] for x in f.cve if x in m]
                    if vals:
                        f.epss = max(vals)
        status["epss"] = "ok"
    except Exception as e:
        status["epss"] = f"failed: {type(e).__name__}"
    return status


# ---- `aegis update` ------------------------------------------------------------------------
def _run(cmd, timeout=600):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode == 0, (p.stdout + p.stderr).strip()[-200:]
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"


async def update_all(write_snapshot_to: Path | None = None) -> list[dict]:
    """Refresh every knowledge source and report what changed. Safe to run daily."""
    res = []
    kev, src = await load_kev()
    if write_snapshot_to and kev and src.startswith("live"):
        write_snapshot_to.parent.mkdir(parents=True, exist_ok=True)
        write_snapshot_to.write_text(json.dumps({"dateReleased": dt.datetime.now(dt.timezone.utc).isoformat(), "vulnerabilities": kev}))
    week = (dt.date.today() - dt.timedelta(days=14)).isoformat()
    new = [k for k in kev if k.get("dateAdded", "") >= week]
    res.append({"source": "CISA KEV", "status": "ok" if kev else "failed", "detail": f"{len(kev)} entries, {len(new)} added in last 14 days; {src}"})
    updaters = [("Nuclei templates (community)", "nuclei", ["nuclei", "-update-templates", "-silent"]),
                ("Trivy vulnerability DB", "trivy", ["trivy", "image", "--download-db-only", "--quiet"]),
                ("Semgrep rules", "semgrep", None)]
    for name, binname, cmd in updaters:
        if not shutil.which(binname):
            res.append({"source": name, "status": "skipped", "detail": f"{binname} not installed"}); continue
        if cmd is None:
            res.append({"source": name, "status": "ok", "detail": "registry rules are fetched live on every scan"}); continue
        ok, out = _run(cmd)
        res.append({"source": name, "status": "ok" if ok else "failed", "detail": out or "updated"})
    return res


def recent_kev_markdown(kev: list[dict], days: int = 30) -> str:
    cutoff = (dt.date.today() - dt.timedelta(days=days)).isoformat()
    rows = sorted((k for k in kev if k.get("dateAdded", "") >= cutoff), key=lambda k: k["dateAdded"], reverse=True)
    out = [f"# Newly exploited vulnerabilities (CISA KEV, last {days} days)", f"Generated {dt.date.today()}", "",
           "| Added | CVE | Product | Name |", "|---|---|---|---|"]
    out += [f"| {k['dateAdded']} | {k['cveID']} | {k['vendorProject']} {k['product']} | {k['vulnerabilityName']} |" for k in rows]
    return "\n".join(out) + "\n"
