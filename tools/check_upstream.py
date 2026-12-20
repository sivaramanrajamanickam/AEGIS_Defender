#!/usr/bin/env python3
"""Verify every tool in the registry against GitHub: exists? archived? last push? declared licence.
Writes docs/UPSTREAM_STATUS.md. Set GITHUB_TOKEN to avoid rate limits."""
import os, sys, time, json, datetime as dt
from pathlib import Path
import httpx, yaml

root = Path(__file__).resolve().parent.parent
tools = yaml.safe_load((root / "aegis/registry/tools.yaml").read_text())["tools"]
h = {"Accept": "application/vnd.github+json", "User-Agent": "aegis-upstream-check"}
if os.environ.get("GITHUB_TOKEN"): h["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
rows, problems = [], 0
now = dt.datetime.now(dt.timezone.utc)
with httpx.Client(headers=h, timeout=20) as c:
    for t in tools:
        if not t.get("repo"):
            rows.append((t["name"], "-", "-", "-", "-", "no public repo (proprietary)")); continue
        try:
            r = c.get(f"https://api.github.com/repos/{t['repo']}")
            if r.status_code != 200:
                rows.append((t["name"], t["repo"], "?", "?", "?", f"HTTP {r.status_code}")); problems += 1; continue
            d = r.json(); pushed = dt.datetime.fromisoformat(d["pushed_at"].replace("Z", "+00:00"))
            age = (now - pushed).days
            lic = (d.get("license") or {}).get("spdx_id") or "NOASSERTION"
            flag = "ARCHIVED" if d["archived"] else ("STALE (>365d)" if age > 365 else "active")
            if flag != "active": problems += 1
            rows.append((t["name"], t["repo"], flag, pushed.date().isoformat(), lic, f"declared in registry: {str(t.get('licence'))[:40]}"))
        except Exception as e:
            rows.append((t["name"], t["repo"], "error", "?", "?", type(e).__name__)); problems += 1
        time.sleep(0.1)
out = ["# Upstream status (generated)", f"Generated {now:%Y-%m-%d %H:%M} UTC by tools/check_upstream.py", "",
       "| Tool | Repo | Status | Last push | GitHub licence | Note |", "|---|---|---|---|---|---|"]
out += [f"| {' | '.join(r)} |" for r in rows]
(root / "docs").mkdir(exist_ok=True)
(root / "docs/UPSTREAM_STATUS.md").write_text("\n".join(out) + "\n")
print(f"{len(rows)} tools checked, {problems} need attention -> docs/UPSTREAM_STATUS.md")
