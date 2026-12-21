"""`aegis selftest`: measured detection. Runs AEGIS against the sample lab (vulnerable + secure) and prints the scoreboard."""
from __future__ import annotations

import asyncio
import json
import threading
import time

from ..modules.auth import Account, AuthConfig
from ..modules.web import WebAuditor
from ..scope import Authorisation, Scope, ScopeGuard
from .app import LAB_FLAWS, SEED, make_server

MANIFEST = {
    "disposable": True, "allow_delete": True, "identities": ["alice", "bob", "admin"], "privileged": ["admin"],
    "reset": {"method": "POST", "url": "/__lab/reset"}, "public_paths": ["/api/open/news"],
    "resources": [
        {"name": "alice-doc", "owner": "alice", "read": "/api/documents/1", "write": {"method": "PUT", "url": "/api/documents/1", "json": {"title": "x"}, "field": "title"}},
        {"name": "bob-doc", "owner": "bob", "read": "/api/documents/4", "write": {"method": "PUT", "url": "/api/documents/4", "json": {"title": "x"}, "field": "title"}},
        {"name": "admin-users-api", "owner": "admin", "read": "/api/admin/users"},
        {"name": "alice-graphql", "owner": "alice", "read": {"method": "POST", "url": "/graphql", "json": {"query": "{ document(id: 2) { id title body } }"}}},
        {"name": "alice-download", "owner": "alice", "read": "/download/3"},
        {"name": "alice-disposable", "owner": "alice", "read": "/api/documents/3", "delete": {"method": "DELETE", "url": "/api/documents/3"}},
    ],
    "profile": {"identity": "alice", "read": "/api/me", "write": {"method": "PATCH", "url": "/api/me"}, "safe_field": "nickname", "privileged": {"role": "admin"}},
    "csrf": {"resource": "alice-doc", "identity": "alice"},
    "enumeration": {"url": "/api/login", "known_user": "alice"},
    "registration": {"url": "/api/register", "json": {"username": "reg-{rand}", "password": "Reg-Demo-9!"}, "privileged": {"role": "admin"}},
    "ssrf": {"identity": "alice", "request": {"method": "POST", "url": "/api/fetch"}, "field": "url"},
}


def scan_lab(mode: str, js: bool = True, write: bool = True, manifest: dict | None = None):
    srv = make_server(mode)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        g = ScopeGuard(Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=500),
                       Authorisation("AEGIS self test", "Sample lab authorisation SELFTEST for the built-in lab", time.time() + 3600, "advanced", advanced_approved=True))
        cfg = AuthConfig([Account(u["username"], u["username"], u["password"]) for u in SEED["users"]], base + "/api/login", "json", manifest=manifest or MANIFEST, write_approved=write)
        wa = asyncio.run(WebAuditor(g, base, "advanced", crawl={"enabled": True, "max_pages": 15, "max_depth": 2, "max_seconds": 60, "js": js}, auth_cfg=cfg).run())
        return wa, srv
    finally:
        srv.shutdown()


def run_selftest(browser: bool = True) -> int:
    vuln, _ = scan_lab("vulnerable", js=browser)
    sec, _ = scan_lab("secure", js=browser)
    vr, sr = [f.rule_id for f in vuln.findings], [f.rule_id for f in sec.findings]
    keys = [k for k in LAB_FLAWS if browser or not k.startswith("xss:")]
    print("\nAEGIS self-test against the sample lab (invented data)\n" + "=" * 64)
    miss = fp = 0
    for k in keys:
        found = any(x.startswith(k) for x in vr)
        wrong = any(x.startswith(k) for x in sr)
        miss += (not found)
        fp += wrong
        print(f"  {'FOUND  ' if found else 'MISSED '} {'clean ' if not wrong else 'FALSE+ '} {k:28} {LAB_FLAWS[k][:70]}")
    print("-" * 64)
    print(f"  planted flaws found: {len(keys) - miss}/{len(keys)}   false alarms on the fixed app: {fp}")
    print("  (a perfect score here proves only that these categories work on THIS app; it is not a guarantee about any real site)")
    return 0 if not (miss or fp) else 1
