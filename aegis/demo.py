"""Public demo: anyone may watch AEGIS scan the built-in sample school site and read the report.

This is a separate app from the dashboard (aegis.api) on purpose. It accepts NO address, login or text from the visitor: the only choice is
which of the two built-in copies to scan. The sample site is started for one scan, on a random loopback port, and stopped afterwards, so it is
never reachable from the internet. One scan runs at a time; people who ask while it runs watch the same one. Nothing about visitors is stored.
"""
from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from . import report
from .db import Store
from .lab.app import LAB_FLAWS, SEED, make_server
from .lab.selftest import MANIFEST
from .modules.auth import Account, AuthConfig
from .pipeline import register_target, run_scan
from .scope import Authorisation, Scope

log = logging.getLogger("aegis.demo")
STATIC = Path(__file__).parent / "web" / "demo"
MODES = ("vulnerable", "secure")
MAX_SECONDS = int(os.environ.get("AEGIS_DEMO_MAX_SECONDS", "900"))
NEEDS_BROWSER = tuple(k for k in LAB_FLAWS if k.startswith("xss:"))      # the small public server has no headless browser

CHECK_NAMES = {
    "headers": "Security headers", "disclosure": "Software versions given away", "cookies": "Cookie settings", "https-redirect": "Redirect to HTTPS",
    "tls-cert": "HTTPS certificate", "html": "Page code", "js": "Scripts", "dns-email": "Email spoofing records", "crawl": "Following links across the site",
    "cors": "Which other sites may read the answers", "exposed-files": "Files left open by mistake", "http-methods": "Allowed request types",
    "directory-listing": "Browsable folders", "graphql": "GraphQL interface", "malware-page": "Signs of malware", "api-exposure": "Open APIs",
    "cloud-buckets": "Cloud storage", "dangling-dns": "Abandoned addresses", "ratelimit-burst": "Reaction to many requests",
    "ratelimit-login": "Reaction to repeated logins", "authenticated": "Signing in as two teachers and an admin", "param-probes": "Harmless test values in forms and links",
}


class Run:
    """One scan of one copy of the sample site, plus everything the page needs to show it."""
    def __init__(self, mode: str):
        self.mode, self.status = mode, "queued"
        self.started = self.finished = 0.0
        self.steps: dict[str, dict] = {}
        self.result: dict | None = None
        self.reports: dict[str, str] = {}
        self.error = ""

    def on_check(self, rec):
        self.steps[rec.id] = {"id": rec.id, "name": CHECK_NAMES.get(rec.id, rec.id), "status": "running" if rec.status == "pending" else rec.status}

    def view(self) -> dict:
        end = self.finished or time.time()
        return {"mode": self.mode, "status": self.status, "seconds": round(end - self.started, 1) if self.started else 0, "finished": self.finished or None,
                "steps": list(self.steps.values()), "total_steps": len(CHECK_NAMES), "result": self.result, "error": self.error}


def answer_key(mode: str, rule_ids: list[str]) -> list[dict]:
    """Compare a scan with the list of planted flaws. An item this server cannot test is reported as such, never as a pass."""
    out = []
    for key, text in LAB_FLAWS.items():
        hit = any(r.startswith(key) for r in rule_ids)
        if key in NEEDS_BROWSER and not hit:
            state = "not_tested"
        elif mode == "vulnerable":
            state = "found" if hit else "missed"
        else:
            state = "false_alarm" if hit else "clean"
        out.append({"id": key, "text": text, "state": state})
    return out


async def _scan(run: Run):
    store = Store("sqlite:///:memory:")                       # one throw-away database per scan
    srv = make_server(run.mode)                               # binds 127.0.0.1 only
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        scope = Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=500)
        auth = Authorisation("AEGIS public demo", "Built-in sample site, invented data, started only for this scan", time.time() + 3600, "advanced", advanced_approved=True)
        tid = register_target(store, base, scope, auth, "public-demo")
        cfg = AuthConfig([Account(u["username"], u["username"], u["password"]) for u in SEED["users"]], base + "/api/login", "json", manifest=MANIFEST, write_approved=True)
        sid = await asyncio.wait_for(
            run_scan(store, tid, tools=[], enrich=False, auth_cfg=cfg, on_check=run.on_check,
                     crawl={"enabled": True, "max_pages": 15, "max_depth": 2, "max_seconds": 120, "js": False}), MAX_SECONDS)
        ctx = report.build_context(store, sid)
        key = answer_key(run.mode, [f["rule_id"] for f in ctx["live"]])
        run.reports = {"technical": report.html_report(store, sid), "client": report.html_report(store, sid, client=True)}
        run.result = {"sev": ctx["sev"], "total": len(ctx["live"]), "key": key,
                      "findings": [{"title": f["title"], "severity": f["severity"], "verification": f["verification"], "what": f["guide"]["what"], "why": f["guide"]["why"],
                                    "steps": f["guide"]["steps"]} for f in ctx["live"]]}
    finally:
        await asyncio.to_thread(srv.shutdown)
        srv.server_close()
        store.engine.dispose()


class Desk:
    """Hands out runs: at most one running and one waiting (the other copy), so visitors can never pile up work on the server."""
    def __init__(self):
        self.lock = threading.Lock()
        self.busy = threading.Lock()
        self.active: dict[str, Run] = {}
        self.last: dict[str, Run] = {}
        self.good: dict[str, Run] = {}                         # latest finished scan, for the report links

    def request(self, mode: str) -> Run:
        with self.lock:
            if mode in self.active:
                return self.active[mode]                      # join the scan that is already running
            run = self.active[mode] = Run(mode)
        threading.Thread(target=self._work, args=(run,), daemon=True).start()
        return run

    def current(self, mode: str) -> Run | None:
        with self.lock:
            return self.active.get(mode) or self.last.get(mode)

    def _work(self, run: Run):
        with self.busy:
            run.status, run.started = "running", time.time()
            try:
                asyncio.run(_scan(run))                       # own thread and loop: the page stays responsive while the scan works
                status = "done"
            except Exception as e:  # noqa: BLE001 - shown to the visitor as a plain failure; details go to the server log only
                log.exception("demo scan failed")
                status, run.error = "failed", "The scan took too long and was stopped." if isinstance(e, (TimeoutError, asyncio.TimeoutError)) else "The scan stopped because of an error on the demo server."
            run.finished = time.time()
            with self.lock:
                run.status = status
                self.active.pop(run.mode, None)
                self.last[run.mode] = run                      # a failed scan is shown as failed, never as an older success
                if status == "done":
                    self.good[run.mode] = run


app = FastAPI(title="AEGIS demo", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(GZipMiddleware, minimum_size=1000)
desk = Desk()


@app.middleware("http")
async def sec_headers(request: Request, call_next):
    r = await call_next(request)
    is_report = request.url.path.startswith("/report/")
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "no-referrer"
    r.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    r.headers["Strict-Transport-Security"] = "max-age=31536000"
    r.headers["Cache-Control"] = "no-store"
    r.headers["Content-Security-Policy"] = ("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" if is_report else
                                            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
    return r


def _mode(mode: str) -> str:
    if mode not in MODES:
        raise HTTPException(404)
    return mode


@app.get("/", response_class=HTMLResponse)
def index():
    return (STATIC / "index.html").read_text(encoding="utf-8")


@app.get("/demo.js")
def js():
    return PlainTextResponse((STATIC / "demo.js").read_text(encoding="utf-8"), media_type="application/javascript")


@app.get("/demo.css")
def css():
    return PlainTextResponse((STATIC / "demo.css").read_text(encoding="utf-8"), media_type="text/css")


@app.get("/healthz")
def health():
    return {"ok": True}


@app.post("/scan/{mode}")
def start(mode: str):
    return desk.request(_mode(mode)).view()


@app.get("/scan/{mode}")
def status(mode: str):
    run = desk.current(_mode(mode))
    return run.view() if run else JSONResponse({"mode": mode, "status": "none"})


@app.get("/report/{mode}/{kind}", response_class=HTMLResponse)
def full_report(mode: str, kind: str):
    run = desk.good.get(_mode(mode))
    if not run or kind not in run.reports:
        raise HTTPException(404, "Run a scan first")
    return run.reports[kind]
