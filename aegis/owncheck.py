"""The four checks for the owner of a site, who has more than a visitor sees: the source code, the log files and the files themselves.
Used by the command line and by the dashboard, so both give the same answer."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from . import filecheck, logcheck, unlocked, watchfiles
from .models import Finding

KINDS = {"code": "Unlocked addresses in the source code", "log": "Signs of a break-in in the log files", "file": "Dangerous files", "watch": "Changed files"}
CAPS = {
    "code": [("own-code", "Addresses that read or change data without asking for login and role", ["web:own"], "the site's source code", "Reads the program, does not run it. Next.js, Express, Flask, FastAPI and plain PHP")],
    "log": [("own-log", "Traces of a break-in in the server's log", ["web:own"], "the web server's log files", "A log never holds what was typed into a form. A clean result is no proof")],
    "file": [("own-file", "Dangerous files, looked at without running them", ["web:own"], "the files", "Signs and fingerprints only"), ("own-ask", "Fingerprints known to VirusTotal and MalwareBazaar", ["web:asked"], "free keys AEGIS_VT_KEY and AEGIS_ABUSECH_KEY", "Not known there does not mean clean")],
    "watch": [("own-watch", "Files that changed since the last look", ["web:own"], "the site's folder and the memory of the last look", "Tells that a file changed, not who did it")],
}


def memory_path(folder: str) -> Path:
    p = Path(folder).resolve()
    return Path(f"aegis_watch_{re.sub(r'[^A-Za-z0-9_-]', '_', p.name)[:40]}_{hashlib.sha256(str(p).encode()).hexdigest()[:8]}.json")


def run(kind: str, paths: list[str], *, remember: str | None = None, accept: bool = False, skip: tuple = (), online: bool = True) -> dict:
    """{'findings', 'lines' (plain text), 'summary', 'checks', 'complete'}"""
    fs: list[Finding] = []
    lines: list[str] = []
    checks: list[dict] = []
    ok, name = True, Path(paths[0]).resolve().name or "site"
    if kind == "code":
        rs, notes = unlocked.read(paths[0])
        fs, ok = unlocked.findings(rs, name), bool(rs)
        lines, summary = unlocked.table(rs), unlocked.summary(rs, notes)
    elif kind == "log":
        fs, info = logcheck.analyse(paths, name)
        summary, ok = logcheck.summary(info), info["understood"] > 0
    elif kind == "file":
        res: list = []
        left: list[str] = []
        for p in paths:
            a, b = filecheck.check(p)
            res += a
            left += b
        vt, bz = filecheck.keys()
        note = filecheck.ask(res, vt, bz) if online else "VirusTotal and MalwareBazaar were NOT asked (offline)"
        asked = any(v and not v.startswith("NOT") for r in res for v in r.asked.values())
        checks.append({"id": "asked", "status": "executed" if asked else "skipped", "detail": note or "asked"})
        fs, ok = filecheck.findings(res, name), bool(res)
        show = [r for r in res if r.verdict != "no signs found"] if len(res) > 5 else res
        lines = "\n\n".join(filecheck.text(r) for r in show).splitlines()
        summary = f"{len(res)} files looked at, {sum(r.verdict == 'DANGEROUS' for r in res)} dangerous, {sum(r.verdict == 'SUSPICIOUS' for r in res)} suspicious" + "".join("; " + x for x in [note, *left[:8]] if x) + ". No sign found is no proof that a file is clean"
    elif kind == "watch":
        root = Path(paths[0]).resolve()
        mem = Path(remember).resolve() if remember else memory_path(paths[0]).resolve()
        if root == mem.parent or root in mem.parents:
            raise ValueError("the memory must not lie inside the watched folder: an intruder could change it too. Give another place with --remember")
        old = json.loads(mem.read_text(encoding="utf-8")) if mem.exists() else None
        new = watchfiles.picture(paths[0], tuple(skip) or tuple((old or {}).get("skip", ())))
        if old:
            diff = watchfiles.compare(old, new)
            fs = watchfiles.findings(paths[0], diff, name, old["made"])
            lines = [f"{k:8} {f}" for k in ("new", "changed", "gone") for f in diff[k][:200]]
            summary = f"{len(new['files'])} files compared with the look of {mem.name} (check code {watchfiles.code(old)}): {len(diff['new'])} new, {len(diff['changed'])} changed, {len(diff['gone'])} gone"
            if accept:
                summary += f". The new state is remembered now, check code {watchfiles.code(new)}"
            elif any(diff.values()):
                summary += ". The memory was NOT replaced; use --accept (or tick the box) if the changes are yours"
        else:
            summary = f"First look: {len(new['files'])} files remembered in {mem}, check code {watchfiles.code(new)}. Write the code down and keep the file on another disk. Nothing was compared yet"
        if new["unread"]:
            summary += f". {len(new['unread'])} files could not be read"
        if not old or accept:
            mem.write_text(json.dumps(new), encoding="utf-8")
    else:
        raise ValueError(f"unknown check: {kind}")
    checks.insert(0, {"id": "own", "status": "executed" if ok else "error", "detail": summary})
    return {"findings": fs, "lines": lines, "summary": summary, "checks": checks, "complete": ok, "name": name}


def store(st, kind: str, r: dict, authorised_by: str = "self", statement: str = "Check of an own website by its owner") -> str:
    from .host import runner
    tool = {"code": "aegis-code", "log": "aegis-log", "file": "aegis-file", "watch": "aegis-watch"}[kind]
    host = re.sub(r"[^A-Za-z0-9.-]", "-", r["name"]).strip("-.")[:60] or "site"
    return runner._persist(st, host, "own-" + kind, r["findings"], r["checks"], [{"tool": tool, "status": "ok" if r["complete"] else "failed", "detail": r["summary"], "findings": len(r["findings"])}],
                           [{"type": "own_check", "value": KINDS[kind]}], authorised_by, statement, [], {"kind": "own-" + kind}, caps=CAPS[kind])
