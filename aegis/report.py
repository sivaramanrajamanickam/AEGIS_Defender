"""Report generation: self-contained HTML (print to PDF from any browser), JSON, CSV."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import correlation, remediation, risk
from .models import SEVERITY_ORDER

ENV = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"), autoescape=select_autoescape(["html"]))


def build_context(store, scan_id: str, previous_scan_id: str | None = None, client: bool = False) -> dict:
    sc = store.get_scan(scan_id)
    tgt = store.get_target(sc.target_id)
    findings = store.findings(scan_id)
    summ = json.loads(sc.summary_json or "{}")
    prio = summ.get("priority", {})
    rem = store.remediation(sc.target_id)
    for f in findings:
        f["priority"] = prio.get(f["id"], 0)
        f["guide"] = remediation.guide_for(f)
        f["fix_status"] = rem.get(f["id"], {}).get("status", "open")
        f["fix_note"] = rem.get(f["id"], {}).get("note", "")
        f["deadline"] = remediation.CLIENT_NOTES.get(f["severity"], "")
    findings.sort(key=lambda f: -f["priority"])
    live = [f for f in findings if f["verification"] != "false_positive"]
    sev = Counter(f["severity"] for f in live)
    groups = defaultdict(list)
    for f in live:
        groups[f["root_cause"] or "Other"].append(f)
    plan = sorted(({"root_cause": k, "count": len(v), "top": max(x["priority"] for x in v), "max_sev": max((x["severity"] for x in v), key=lambda s: SEVERITY_ORDER[s]),
                    "fix": next((x["remediation"] for x in v if x["remediation"]), ""), "findings": v,
                    "bundle": remediation.bundle_for(k, v)} for k, v in groups.items()),
                  key=lambda g: -g["top"])
    cov = json.loads(sc.coverage_json or "{}")
    diff = None
    if previous_scan_id:
        diff = correlation.diff_scans(store.findings(previous_scan_id), findings)
    return {
        "scan": sc, "target": tgt, "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "findings": findings, "live": live, "sev": {s: sev.get(s, 0) for s in ("critical", "high", "medium", "low", "info")},
        "plan": plan, "coverage": cov, "summary": summ, "tools": store.tool_execs(scan_id),
        "verification": Counter(f["verification"] for f in findings), "diff": diff,
        "methodology": risk.METHODOLOGY, "assets": summ.get("assets", []),
        "fp": [f for f in findings if f["verification"] == "false_positive"],
        "raw_vs_unique": (summ.get("raw_findings", 0), len(findings)), "client": client,
        "fixed": sum(1 for f in live if f["fix_status"] == "fixed"),
    }


def html_report(store, scan_id, previous_scan_id=None, client: bool = False) -> str:
    return ENV.get_template("report.html").render(**build_context(store, scan_id, previous_scan_id, client))


def json_report(store, scan_id) -> str:
    c = build_context(store, scan_id)
    return json.dumps({"scan_id": scan_id, "target": c["target"].url, "profile": c["scan"].profile, "generated": c["generated"],
                       "findings": c["findings"], "coverage": c["coverage"], "attack_paths": c["summary"].get("attack_paths", []),
                       "assets": c["assets"], "methodology": c["methodology"]}, indent=2)


def csv_report(store, scan_id) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["priority", "severity", "verification", "confidence", "title", "root_cause", "asset", "url", "sources", "cwe", "cve", "remediation"])
    for f in build_context(store, scan_id)["findings"]:
        w.writerow([f["priority"], f["severity"], f["verification"], f["confidence"], f["title"], f["root_cause"], f["asset"], f["url"],
                    ";".join(f["sources"]), ";".join(f["cwe"]), ";".join(f["cve"]), f["remediation"]])
    return out.getvalue()
