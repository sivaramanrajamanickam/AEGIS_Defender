"""Threat-intel enrichment: CISA KEV and FIRST EPSS (both free public APIs).
Failures are returned, never silenced, and shown in the coverage report."""
from __future__ import annotations

import httpx

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"


async def enrich(findings) -> dict:
    cves = sorted({c for f in findings for c in f.cve})
    status = {"cves": len(cves), "kev": "skipped", "epss": "skipped"}
    if not cves:
        return status
    async with httpx.AsyncClient(timeout=20) as c:
        try:
            kev = {v["cveID"] for v in (await c.get(KEV_URL)).json().get("vulnerabilities", [])}
            for f in findings:
                f.kev = any(x in kev for x in f.cve)
            status["kev"] = "ok"
        except Exception as e:
            status["kev"] = f"failed: {type(e).__name__}"
        try:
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
