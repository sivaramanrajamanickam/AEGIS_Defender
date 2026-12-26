"""Did a file of my site change without me? The first look remembers the fingerprint of every file, later looks compare.

The memory is only replaced when the owner says so (accept=True after an own update), otherwise an intruder's change would become the new normal by itself.
It belongs on another computer or disk: whoever can change the site could change a memory that lies next to it. A short check code is printed, to be written down."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import time
from pathlib import Path

from . import filecheck
from .models import Finding, Verification as V

SKIP = (".git/*", "*/.git/*", "*.log", "*/cache/*", "cache/*", ".next/cache/*", "*/sessions/*", "tmp/*", "*.pid", "*.sock")
CODE = re.compile(r"(?i)\.(?:php\d?|phtml|phar|js|mjs|cjs|ts|tsx|jsx|jsp|aspx?|ashx|py|rb|pl|cgi|sh|html?|htaccess|conf|ini|env|config|json|ya?ml)$|(^|/)\.htaccess$|(^|/)\.env")
UPLOAD = re.compile(r"(?i)(^|/)(uploads?|files|media|images?|img|pictures?|tmp|temp)/")
MAX_FILES = 200_000


def picture(folder: str, skip: tuple = ()) -> dict:
    root = Path(folder).resolve()
    if not root.is_dir():
        raise ValueError(f"folder not found: {folder}")
    files, unread = {}, []
    for f in sorted(root.rglob("*")):
        rel = f.relative_to(root).as_posix()
        if any(fnmatch.fnmatch(rel, s) for s in (*SKIP, *skip)):
            continue
        if f.is_symlink():
            files[rel] = {"link": str(f.readlink())}
            continue
        if not f.is_file():
            continue
        if len(files) >= MAX_FILES:
            raise ValueError(f"more than {MAX_FILES} files: choose a smaller folder or leave parts out with --skip")
        try:
            h = hashlib.sha256()
            with open(f, "rb") as fh:
                while part := fh.read(1 << 20):
                    h.update(part)
            files[rel] = {"sha256": h.hexdigest(), "size": f.stat().st_size, "run": bool(f.stat().st_mode & 0o111)}
        except OSError:
            unread.append(rel)
    return {"made": time.time(), "files": files, "unread": unread, "skip": list(skip)}


def code(p: dict) -> str:
    """Short check code of a memory: if it differs from the one written down, the memory itself was changed."""
    return hashlib.sha256(json.dumps(p["files"], sort_keys=True).encode()).hexdigest()[:16]


def compare(old: dict, new: dict) -> dict[str, list[str]]:
    a, b = old["files"], new["files"]
    return {"new": [f for f in b if f not in a], "changed": [f for f in b if f in a and {k: v for k, v in b[f].items() if k != "size"} != {k: v for k, v in a[f].items() if k != "size"}],
            "gone": [f for f in a if f not in b and f not in new["unread"]]}


def findings(folder: str, diff: dict[str, list[str]], asset: str, since: float) -> list[Finding]:
    root, out = Path(folder).resolve(), []
    day = time.strftime("%d %b %Y %H:%M UTC", time.gmtime(since))
    for how in ("new", "changed"):
        for rel in diff[how]:
            f = root / rel
            try:
                r = filecheck.look(rel, f.read_bytes()) if f.is_file() and not f.is_symlink() and f.stat().st_size <= 10_000_000 else None
            except OSError:
                r = None
            isc = bool(CODE.search(rel))
            planted = how == "new" and isc and UPLOAD.search(rel) and re.search(r"(?i)\.(php\d?|phtml|phar|jsp|aspx?|ashx|cgi|pl|py|sh|htaccess)$", rel)
            bad = r is not None and r.verdict in ("DANGEROUS", "SUSPICIOUS")
            sev = "critical" if planted or (r and r.verdict == "DANGEROUS") else "high" if bad else "medium" if isc else "info"
            out.append(Finding(title=f"File {'added' if how == 'new' else 'changed'} since the last look: {rel[-90:]}", category="file-change", severity=sev, asset=asset, url=rel, source="aegis-watch", rule_id=f"watch:{how}:{rel}",
                               evidence=f"{how} since {day}" + ("; a program file in an upload folder" if planted else "") + ("; " + "; ".join(t for _, _, t in r.signs[:4]) if r and r.signs else "") + (f". SHA-256 {r.sha256}" if r else ""),
                               confidence="high" if planted or bad else "medium", verification=V.LIKELY.value if planted or bad else V.NEEDS_MANUAL.value if isc else V.INFORMATIONAL.value, cwe=["CWE-506"] if planted or bad else [],
                               impact="If nobody of you did this, somebody else can write to the site.", remediation="Was it your own update? Then run the command again with --accept. If not: keep a copy, restore the file from a clean backup, run `aegis log-check` for that time, and change all passwords."))
    if diff["gone"]:
        out.append(Finding(title=f"{len(diff['gone'])} files disappeared since the last look", category="file-change", severity="medium" if any(CODE.search(x) for x in diff["gone"]) else "info", asset=asset, source="aegis-watch", rule_id="watch:gone",
                           evidence=", ".join(diff["gone"][:12])[:600], confidence="high", verification=V.NEEDS_MANUAL.value, impact="Somebody may have deleted parts of the site or its protection.", remediation="Compare with your last backup."))
    return out
