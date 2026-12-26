"""Host audit orchestration: collect (local) or import (client machine) -> analyse -> persist as a scan.

A host scan is stored like a website scan (target url `host://NAME`) so the same Fix list, status tracking, reports and
client report work unchanged.
"""
from __future__ import annotations

import asyncio
import json
import os
import platform
import re
import shutil
import socket
import subprocess  # nosec B404 - fixed argv only
import tempfile
import time
from pathlib import Path

from .. import correlation, coverage, risk
from ..db import Project, Scan, Store, Target, ToolExecution
from ..models import Finding, Verification as V
from ..modules import malware
from ..scope import Authorisation, Scope
from .analyze import analyze, open_port_assets

HERE = Path(__file__).parent


class HostError(Exception):
    pass


def collect_local(check_updates: bool = False, timeout: int = 300) -> dict:
    sysname = platform.system()
    if sysname == "Windows":
        ps = shutil.which("powershell") or shutil.which("pwsh")
        if not ps:
            raise HostError("PowerShell not found")
        out = Path(tempfile.mkdtemp(prefix="aegis_host_")) / "host.json"
        cmd = [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(HERE / "collect_windows.ps1"), "-Out", str(out)]
        if check_updates:
            cmd.append("-CheckUpdates")
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)  # nosec B603
        if not out.exists():
            raise HostError(f"Windows collector produced no output: {p.stderr.strip()[:300] or p.stdout.strip()[:300]}")
        try:
            data = json.loads(out.read_text(encoding="utf-8-sig"))
        finally:
            shutil.rmtree(out.parent, ignore_errors=True)
        return data
    if sysname == "Linux":
        from . import collect_linux
        return collect_linux.collect()
    raise HostError(f"{sysname} is not supported yet (Windows and Linux only)")


def load_report(path: str) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as e:
        raise HostError(f"Cannot read host report {path}: {e}")
    if (data.get("meta") or {}).get("collector") not in ("aegis-windows", "aegis-linux"):
        raise HostError("Not an AEGIS host report (missing meta.collector)")
    return data


def _persist(store: Store, hostname: str, kind: str, findings: list[Finding], checks: list[dict], tools: list[dict], assets: list[dict],
             authorised_by: str, statement: str, na: list[dict], params: dict, caps=None) -> str:
    url = f"host://{hostname}"
    auth = Authorisation(authorised_by=authorised_by, statement=statement, expires_at=time.time() + 3600, profile="passive")
    auth.validate()
    scope = Scope(include_hosts=[hostname])
    from dataclasses import asdict
    with store.session() as s:
        proj = Project(name="hosts")
        s.add(proj)
        s.flush()
        t = Target(project_id=proj.id, url=url, scope_json=json.dumps(asdict(scope)), auth_json=json.dumps(asdict(auth)))
        s.add(t)
        s.flush()
        sc = Scan(target_id=t.id, profile="passive", status="running", params_json=json.dumps(params))
        s.add(sc)
        s.commit()
        sid = sc.id
        tid = t.id
    store.audit("host_audit_started", f"{url} by {authorised_by}", sid)
    deduped = correlation.deduplicate(findings)
    paths = correlation.attack_paths(deduped)
    ranked = risk.rank(deduped)
    caps = caps or coverage.HOST_CAPABILITIES
    cov = coverage.compute(checks, tools, caps=caps)
    store.clear_findings(sid)
    store.add_findings(sid, [f for f, _ in ranked])
    with store.session() as s:
        for tl in tools:
            s.add(ToolExecution(scan_id=sid, tool=tl["tool"], status=tl["status"], detail=tl.get("detail", ""), findings=tl.get("findings", 0),
                                raw_output=tl.get("raw", "")[:200_000], findings_json=json.dumps([f.to_dict() for f in findings if f.source == tl["tool"]])))
        sc = s.get(Scan, sid)
        sc.status, sc.finished = "done", time.time()
        sc.coverage_json = json.dumps(cov)
        sc.summary_json = json.dumps({"attack_paths": paths, "intel": {"kev": "n/a for host audits", "epss": "n/a"}, "assets": assets, "tools": tools,
                                      "raw_findings": len(findings), "priority": {f.id: p for f, p in ranked}, "profile": "passive",
                                      "kind": kind, "not_assessed": na})
        s.commit()
    store.audit("host_audit_finished", f"{len(deduped)} findings", sid)
    return sid


def run_host_audit(store: Store, data: dict, authorised_by: str, statement: str, extra: list[tuple[str, list[Finding], str]] | None = None, check_cves: bool = True) -> str:
    """data: collector JSON. extra: [(tool_id, findings, detail)] e.g. malware scan results."""
    findings, na = analyze(data)
    host = data["meta"]["hostname"]
    admin = data["meta"].get("is_admin", data["meta"].get("is_root"))
    tools = [{"tool": "aegis-host", "status": "ok", "detail": f"{len(findings)} findings; {len(na)} items not assessed", "findings": len(findings)}]
    checks = [{"id": "collect", "status": "executed", "detail": ""}, {"id": "privileged", "status": "executed" if admin else "skipped",
                                                                      "detail": "" if admin else "not run as Administrator/root - privileged checks skipped"}]
    from .. import kev
    try:                                                     # offline: the rule pack ships with AEGIS
        fs, tool = kev.host_findings(data)
    except Exception as e:  # noqa: BLE001 - shown in the report, never hidden
        fs, tool = [], {"tool": "aegis-kev", "status": "failed", "detail": f"{type(e).__name__}: {e} - the CISA list was NOT checked", "findings": 0}
    findings += fs
    tools.append(tool)
    checks.append({"id": "kev", "status": "executed" if tool["status"] == "ok" else "error", "detail": tool["detail"]})
    if check_cves:
        from .. import intel, vulns

        async def _cves():
            fs, tool = await vulns.host_vulns(data)
            if fs:
                try:
                    kev, _src = await intel.load_kev()
                    await intel.enrich(fs, kev)
                except Exception:
                    pass
            return fs, tool
        fs, tool = asyncio.run(_cves())
        findings += fs
        tools.append(tool)
        checks.append({"id": "vulns", "status": "executed" if tool["status"] == "ok" else ("skipped" if tool["status"] == "skipped" else "error"), "detail": tool["detail"]})
    else:
        checks.append({"id": "vulns", "status": "skipped", "detail": "CVE matching disabled (--offline)"})
    for tid, fs, detail in extra or []:
        findings += fs
        tools.append({"tool": tid, "status": "ok", "detail": detail, "findings": len(fs)})
    osd = data.get("os") or {}
    assets = [{"type": "host", "value": host, "os": osd.get("caption") or osd.get("pretty"), "build": osd.get("build") or osd.get("kernel"),
               "software": len(data.get("software") or [])}] + open_port_assets(data)
    return _persist(store, host, data["meta"]["collector"], findings, checks, tools, assets, authorised_by, statement, na, {"kind": "host"})


# ---------------------------------------------------------------------------------------------------------------------------
CLAM = re.compile(r"^(.*): (\S.*) FOUND$")


def parse_clamscan(text: str, host: str) -> list[Finding]:
    out = []
    for line in text.splitlines():
        m = CLAM.match(line.strip())
        if m:
            path, sig = m.groups()
            eicar = "eicar" in sig.lower()
            out.append(Finding(title=f"ClamAV detected malware: {sig}", category="malware-indicator", severity="high" if eicar else "critical", asset=host, url=path,
                               source="clamav", rule_id=f"malware:clamav:{path}", evidence=f"{path}: {sig}", confidence="high", verification=V.CONFIRMED.value if not eicar else V.CONFIRMED.value,
                               impact="Known malware signature matched this file." + (" (EICAR is a harmless antivirus test file.)" if eicar else ""),
                               remediation="Quarantine or delete the file after preserving a copy for investigation; find how it arrived; rotate credentials if it was on a server."))
    return out


def malware_scan(path: str, host: str | None = None, timeout: int = 1800) -> tuple[list[Finding], list[dict], list[dict]]:
    """Built-in web-shell/skimmer signatures + ClamAV when installed. Returns (findings, tool_summary, assets)."""
    host = host or socket.gethostname()
    findings: list[Finding] = []
    tools = []
    fs, st = malware.scan_path(path, asset=host)
    findings += fs
    tools.append({"tool": "aegis-malware", "status": "ok", "detail": f"{st.files} files scanned" + (" (truncated at file limit)" if st.truncated else "") +
                  (f"; {st.skipped_big} skipped as too large" if st.skipped_big else ""), "findings": len(fs)})
    clam = shutil.which("clamscan")
    if clam:
        try:
            p = subprocess.run([clam, "-r", "--infected", "--no-summary", "--max-filesize=50M", path], capture_output=True, text=True, timeout=timeout)  # nosec B603
            if p.returncode in (0, 1):
                cf = parse_clamscan(p.stdout, host)
                findings += cf
                tools.append({"tool": "clamav", "status": "ok", "detail": f"{len(cf)} infected files", "findings": len(cf), "raw": p.stdout[-5000:]})
            else:
                tools.append({"tool": "clamav", "status": "failed", "detail": f"exit {p.returncode}: {p.stderr.strip()[:200]} (signature database missing? run freshclam)"})
        except subprocess.TimeoutExpired:
            tools.append({"tool": "clamav", "status": "timeout", "detail": f"exceeded {timeout}s"})
    else:
        tools.append({"tool": "clamav", "status": "unavailable", "detail": "clamscan not installed (free: apt install clamav / choco install clamav)"})
    return findings, tools, [{"type": "scanned_path", "value": str(path)}]


def run_malware_scan(store: Store, path: str, authorised_by: str, statement: str) -> str:
    host = socket.gethostname()
    findings, tools, assets = malware_scan(path, host)
    checks = [{"id": "collect", "status": "executed", "detail": "malware file scan only"}]
    return _persist(store, host, "malware-scan", findings, checks, tools, assets, authorised_by, statement, [], {"kind": "malware", "path": path})


# ---------------------------------------------------------------------------------------------------------------------------
def parse_lynis(text: str, host: str) -> list[Finding]:
    """Parse /var/log/lynis-report.dat style output (warning[]= / suggestion[]=)."""
    out = []
    for line in text.splitlines():
        m = re.match(r"^(warning|suggestion)\[\]=([^|]*)\|([^|]*)\|([^|]*)\|", line)
        if not m:
            continue
        kind, tid, msg, detail = m.groups()
        out.append(Finding(title=f"Lynis: {msg.strip()}", category="host-hardening", severity="medium" if kind == "warning" else "low", asset=host, url=f"host://{host}", source="lynis",
                           rule_id=f"lynis:{tid}", evidence=(detail.strip() if detail.strip() not in ("-", "") else msg.strip())[:300], confidence="medium",
                           verification=V.NEEDS_MANUAL.value, remediation=f"See https://cisofy.com/lynis/controls/{tid}/ for the control and recommended change."))
    return out


def run_lynis(host: str, timeout: int = 900) -> tuple[list[Finding], dict]:
    exe = shutil.which("lynis")
    if not exe:
        return [], {"tool": "lynis", "status": "unavailable", "detail": "lynis not installed (free: apt install lynis)"}
    rep = Path(tempfile.mkdtemp(prefix="aegis_lynis_")) / "report.dat"
    try:
        p = subprocess.run([exe, "audit", "system", "--quick", "--no-colors", "--quiet", "--report-file", str(rep), "--logfile", str(rep.with_suffix(".log"))],
                           capture_output=True, text=True, timeout=timeout)  # nosec B603
        if not rep.exists():
            return [], {"tool": "lynis", "status": "failed", "detail": f"no report produced (exit {p.returncode}); run as root: {p.stderr.strip()[:200]}"}
        fs = parse_lynis(rep.read_text(errors="replace"), host)
        return fs, {"tool": "lynis", "status": "ok", "detail": f"{len(fs)} warnings/suggestions", "findings": len(fs)}
    except subprocess.TimeoutExpired:
        return [], {"tool": "lynis", "status": "timeout", "detail": f"exceeded {timeout}s"}
    finally:
        shutil.rmtree(rep.parent, ignore_errors=True)
