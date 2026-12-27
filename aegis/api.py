"""AEGIS API + dashboard. Protected by a bearer token (AEGIS_TOKEN). Binds to localhost by default.
Raw tool output and secrets are never returned by list endpoints."""
from __future__ import annotations

import asyncio
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, SecretStr

from . import report
from .db import Store
from .pipeline import register_target, resume_scan, run_scan
from .registry import check_all
from .scope import Authorisation, Scope, ScopeError

app = FastAPI(title="AEGIS", docs_url=None, redoc_url=None)
store = Store()
TOKEN = os.environ.get("AEGIS_TOKEN") or secrets.token_urlsafe(24)
if not os.environ.get("AEGIS_TOKEN"):
    print(f"[AEGIS] No AEGIS_TOKEN set. Temporary access token for this run: {TOKEN}")
bearer = HTTPBearer(auto_error=False)
STATIC = Path(__file__).parent / "web" / "static"
RUNNING: dict[str, asyncio.Task] = {}
PROGRESS: dict[str, list] = {}


def auth(c: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if not c or not hmac.compare_digest(c.credentials, TOKEN):
        raise HTTPException(401, "Invalid or missing token")


class AccountReq(BaseModel):
    label: str = "user"
    username: str = ""
    password: SecretStr = SecretStr("")
    cookie: SecretStr = SecretStr("")
    bearer: SecretStr = SecretStr("")


class ScanReq(BaseModel):
    url: str
    authorised_by: str
    statement: str
    profile: str = "active_safe"
    days: float = 7
    include: list[str] = []
    exclude_hosts: list[str] = []
    exclude_paths: list[str] = []
    max_rps: float = 5
    repo: str | None = None
    tools: list[str] | None = None
    advanced_approved: bool = False
    offline: bool = False
    crawl: bool = True
    max_pages: int = Field(150, ge=1, le=1000)
    max_depth: int = Field(4, ge=0, le=10)
    accounts: list[AccountReq] = Field(default_factory=list, max_length=4)
    accounts_authorised: bool = False       # operator confirms the client supplied these accounts for testing
    login_url: str = ""
    login_mode: str = "form"
    user_selector: str = ""
    pass_selector: str = ""
    submit_selector: str = ""
    allow_invalid_tls: bool = False
    verify_url: str = ""
    verify_text: str = ""
    js_crawl: bool = False                  # also explore JavaScript-built pages with a headless browser (needs Playwright)
    visitor_view: bool = False              # open pages like an ordinary visitor, outside scripts included
    manifest: dict | None = None            # controlled-testing manifest (identities, seeded test records, ownership)
    approve_write_tests: bool = False       # operator approves state-changing test requests on the manifest's disposable records
    with_tools: list[Literal["gobuster", "sqlmap", "xsstrike"]] = []        # optional tools, run only when named
    zap_active: bool = False                # ZAP full active attack scan (advanced + approval only)


@app.middleware("http")
async def sec_headers(request: Request, call_next):
    r = await call_next(request)
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "no-referrer"
    r.headers["Cache-Control"] = "no-store"
    r.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'"
    return r


@app.get("/", response_class=HTMLResponse)
def index():
    return (STATIC / "index.html").read_text(encoding="utf-8")


@app.get("/static/app.js")
def js():
    return PlainTextResponse((STATIC / "app.js").read_text(encoding="utf-8"), media_type="application/javascript")


@app.get("/api/exploits", dependencies=[Depends(auth)])
def exploit_lookup(q: str = Query(..., min_length=3, max_length=80)):
    from . import exploits
    return {"made": exploits.index()["made"], "rows": exploits.search(q)}


@app.get("/api/tools", dependencies=[Depends(auth)])
def tools():
    return [r.to_dict() for r in check_all()]


@app.post("/api/scans", dependencies=[Depends(auth)])
async def start(req: ScanReq):
    from urllib.parse import urlparse
    if req.zap_active:
        missing = [m for ok, m in ((req.profile == "advanced", 'set "How deep?" to Advanced (it is currently ' + req.profile.replace("_", "-") + ")"),
                                   (req.advanced_approved, 'tick the "I approve Advanced testing" box')) if not ok]
        if missing:
            raise HTTPException(400, "ZAP active scanning is not started yet - please " + " and ".join(missing) + ". It submits forms and sends attack payloads, so use it on a test copy or with the client's explicit OK.")
    auth_cfg = None
    if req.login_mode == "manual" and not req.accounts:
        raise HTTPException(400, "Manual login: type a label for Account 1 (e.g. 'user') so AEGIS knows which signed-in session this is. No password is needed.")
    if req.accounts:
        if not req.accounts_authorised:
            raise HTTPException(400, "Confirm that the client supplied these test accounts for this assessment (accounts_authorised).")
        if req.profile == "passive":
            raise HTTPException(400, "Signed-in testing needs profile active_safe or advanced.")
        if req.login_mode not in ("form", "json", "oauth", "browser", "manual"):
            raise HTTPException(400, "login_mode must be 'form', 'json', 'oauth', 'browser' or 'manual'")
        from .modules.auth import Account, AuthConfig
        auth_cfg = AuthConfig([Account(a.label.strip()[:30] or f"user{i + 1}", a.username, a.password.get_secret_value(), a.cookie.get_secret_value(), a.bearer.get_secret_value())
                               for i, a in enumerate(req.accounts)], req.login_url, req.login_mode)
        import re as _re
        for nm, val in (("user_selector", req.user_selector), ("pass_selector", req.pass_selector), ("submit_selector", req.submit_selector)):
            if val and not _re.fullmatch(r"[#.\w\-\[\]=\"'\s:>]{1,100}", val):
                raise HTTPException(400, f"{nm}: use a simple CSS selector such as #password or input[name=pass]")
            setattr(auth_cfg, nm, val.strip())
        if bool(auth_cfg.user_selector) != bool(auth_cfg.pass_selector):
            raise HTTPException(400, "Give BOTH the username box and the password box (e.g. #credential and #password), or neither.")
        auth_cfg.allow_invalid_tls, auth_cfg.verify_url, auth_cfg.verify_text = req.allow_invalid_tls, req.verify_url.strip()[:300], req.verify_text.strip()[:200]
        if req.manifest:
            from .modules import identity_matrix
            try:
                identity_matrix.parse(req.manifest, [a.label for a in auth_cfg.accounts])
            except ValueError as e:
                raise HTTPException(400, f"Test manifest: {e}")
            auth_cfg.manifest = req.manifest
            if req.approve_write_tests:
                bad = [m for ok, m in ((req.profile == "advanced" and req.advanced_approved, 'set "How deep?" to Advanced and tick the Advanced approval box'),
                                       (req.manifest.get("disposable") is True, 'the manifest must contain "disposable": true (the records are throw-away test data)')) if not ok]
                if bad:
                    raise HTTPException(400, "Write tests are not started - please " + " and ".join(bad) + ".")
                auth_cfg.write_approved = True
        store.audit("auth_accounts_declared", f"{req.url} labels={[a.label for a in auth_cfg.accounts]} manifest={bool(auth_cfg.manifest)} write_tests={auth_cfg.write_approved} (credentials held in memory only)")
    try:
        scope = Scope(include_hosts=req.include or [urlparse(req.url).hostname], exclude_hosts=req.exclude_hosts,
                      exclude_paths=req.exclude_paths, max_rps=req.max_rps)
        a = Authorisation(req.authorised_by, req.statement, time.time() + req.days * 86400, req.profile, req.advanced_approved)
        tid = register_target(store, req.url, scope, a)
    except ScopeError as e:
        raise HTTPException(400, str(e))
    holder = {}

    def note(t, m):
        PROGRESS.setdefault(holder.get("id", tid), []).append({"t": time.time(), "tool": t, "msg": m})

    async def job():
        try:
            holder["id"] = await run_scan(store, tid, repo=req.repo, tools=req.tools, with_tools=req.with_tools, enrich=not req.offline, progress=note,
                                       crawl={"enabled": req.crawl, "max_pages": req.max_pages, "max_depth": req.max_depth, "js": req.js_crawl, "visitor": req.visitor_view}, auth_cfg=auth_cfg, zap_active=req.zap_active)
        except Exception as e:
            PROGRESS.setdefault(tid, []).append({"t": time.time(), "tool": "pipeline", "msg": f"FAILED: {e}"})
    task = asyncio.create_task(job())
    RUNNING[tid] = task
    await asyncio.sleep(0.3)
    return {"target_id": tid}


class HostReq(BaseModel):
    authorised_by: str = "self"
    statement: str = "Audit of own computer by its owner"
    check_updates: bool = False
    offline: bool = False
    malware_path: str | None = None
    report: dict | None = None          # JSON produced by collect_windows.ps1 / collect_linux.py on another computer


@app.post("/api/host/audit", dependencies=[Depends(auth)])
async def host_audit(req: HostReq):
    """Audit the computer AEGIS runs on (report=None) or analyse a report imported from a client's computer."""
    from .host import runner
    def work():
        data = req.report if req.report is not None else runner.collect_local(check_updates=req.check_updates)
        if (data.get("meta") or {}).get("collector") not in ("aegis-windows", "aegis-linux"):
            raise runner.HostError("Not an AEGIS host report (missing meta.collector)")
        extra = []
        if req.malware_path and req.report is None:
            fs, tools, _ = runner.malware_scan(req.malware_path, data["meta"]["hostname"])
            extra = [(t["tool"], [f for f in fs if f.source == t["tool"]], t["detail"]) for t in tools]
        return runner.run_host_audit(store, data, req.authorised_by, req.statement, extra, check_cves=not req.offline)
    try:
        sid = await asyncio.to_thread(work)
    except (runner.HostError, ScopeError, ValueError) as e:
        raise HTTPException(400, str(e))
    return {"scan_id": sid}


class OwnReq(BaseModel):
    paths: list[str]
    remember: str | None = None
    accept: bool = False
    offline: bool = False


@app.post("/api/own/{kind}", dependencies=[Depends(auth)])
async def own_check(kind: str, req: OwnReq):
    """Source code, log files, suspicious files or changed files of an own site, on the computer AEGIS runs on."""
    from . import owncheck
    if kind not in owncheck.KINDS:
        raise HTTPException(404, "unknown check")
    paths = [p.strip() for p in req.paths if p.strip()]
    if not paths:
        raise HTTPException(400, "Give a file or folder on this computer")

    def work():
        r = owncheck.run(kind, paths, remember=req.remember or None, accept=req.accept, online=not req.offline)
        return r, owncheck.store(store, kind, r)
    try:
        r, sid = await asyncio.to_thread(work)
    except (OSError, ValueError, KeyError) as e:
        raise HTTPException(400, str(e))
    return {"scan_id": sid, "summary": r["summary"], "complete": r["complete"], "findings": len(r["findings"]), "lines": r["lines"][:400]}


@app.get("/api/scans", dependencies=[Depends(auth)])
def scans():
    out = []
    for s in store.list_scans():
        t = store.get_target(s.target_id)
        out.append({"id": s.id, "url": t.url if t else "", "profile": s.profile, "status": s.status, "started": s.started,
                    "counts": _counts(s.id)})
    return out


def _counts(sid):
    c = {}
    for f in store.findings(sid):
        if f["verification"] != "false_positive":
            c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c


@app.get("/api/intel", dependencies=[Depends(auth)])
async def intel_recent(days: int = 30):
    from . import intel
    kev, src = await intel.load_kev()
    cutoff = (__import__("datetime").date.today() - __import__("datetime").timedelta(days=min(days, 365))).isoformat()
    rows = sorted((k for k in kev if k.get("dateAdded", "") >= cutoff), key=lambda k: k["dateAdded"], reverse=True)[:100]
    return {"source": src, "total": len(kev), "recent": rows}


@app.post("/api/intel/update", dependencies=[Depends(auth)])
async def intel_update():
    from . import intel
    return await intel.update_all()


@app.get("/api/progress/{target_id}", dependencies=[Depends(auth)])
def progress(target_id: str):
    ev = PROGRESS.get(target_id, [])
    sc = [s for s in store.list_scans(target_id)]
    return {"events": ev, "scan_id": sc[0].id if sc else None, "status": sc[0].status if sc else "starting"}


@app.get("/api/scans/{sid}", dependencies=[Depends(auth)])
def scan(sid: str):
    s = store.get_scan(sid)
    if not s:
        raise HTTPException(404)
    ctx = report.build_context(store, sid)
    sm = ctx["summary"]
    return {"id": sid, "status": s.status, "profile": s.profile, "target": ctx["target"].url, "findings": ctx["findings"],
            "coverage": ctx["coverage"], "attack_paths": sm.get("attack_paths", []), "assets": sm.get("assets", []),
            "tools": [{"tool": t.tool, "status": t.status, "detail": t.detail, "findings": t.findings} for t in ctx["tools"]],
            "plan": [{**{k: v for k, v in g.items() if k != "findings"}, "ids": [x["id"] for x in g["findings"]]} for g in ctx["plan"]], "sev": ctx["sev"],
            "fixed": ctx["fixed"], "total": len(ctx["live"])}


class RemReq(BaseModel):
    status: str
    note: str = ""


@app.put("/api/scans/{sid}/remediation/{fid}", dependencies=[Depends(auth)])
def set_rem(sid: str, fid: str, body: RemReq):
    sc = store.get_scan(sid)
    if not sc:
        raise HTTPException(404)
    try:
        store.set_remediation(sc.target_id, fid, body.status, body.note)
    except ValueError:
        raise HTTPException(400, "status must be open, in_progress, fixed or accepted_risk")
    return {"ok": True}


@app.get("/api/scans/{sid}/report.{fmt}", dependencies=[Depends(auth)])
def rep(sid: str, fmt: str, previous: str | None = None, client: bool = False):
    if fmt == "html":
        return HTMLResponse(report.html_report(store, sid, previous, client))
    if fmt == "json":
        return PlainTextResponse(report.json_report(store, sid), media_type="application/json")
    if fmt == "csv":
        return PlainTextResponse(report.csv_report(store, sid), media_type="text/csv")
    raise HTTPException(404)


@app.post("/api/scans/{sid}/resume", dependencies=[Depends(auth)])
async def resume(sid: str):
    asyncio.create_task(resume_scan(store, sid))
    return {"ok": True}
