"""Benchmark AEGIS against deliberately vulnerable apps started by the workflow (OWASP Juice Shop, OWASP crAPI) on the runner's own localhost.
These are throw-away containers: authorised by definition. Prints a plain scoreboard; stores nothing secret."""
from __future__ import annotations

import asyncio
import json
import re
import sys
import time
import uuid

import httpx

from aegis.modules.auth import Account, AuthConfig
from aegis.modules.web import WebAuditor
from aegis.scope import Authorisation, Scope, ScopeGuard


def guard(profile="advanced"):
    return ScopeGuard(Scope(include_hosts=["127.0.0.1", "localhost"], allow_private_ips=True, max_rps=12),
                      Authorisation("Benchmark", "Throw-away benchmark container started by the AEGIS benchmark workflow", time.time() + 7200, profile, advanced_approved=True))


def juice(base):
    c = httpx.Client(base_url=base, timeout=30)
    accts, bids = {}, {}
    for n in ("alice", "bob"):
        email, pw = f"{n}-{uuid.uuid4().hex[:6]}@bench.test", "Bench#" + uuid.uuid4().hex[:8]
        r = c.post("/api/Users", json={"email": email, "password": pw, "passwordRepeat": pw, "securityQuestion": {"id": 1, "question": "?"}, "securityAnswer": "x"})
        print(f"[setup] register {n}: HTTP {r.status_code}")
        a = c.post("/rest/user/login", json={"email": email, "password": pw}).json()["authentication"]
        accts[n], bids[n] = Account(n, email, "", bearer=a["token"]), a["bid"]
    man = {"disposable": True, "identities": ["alice", "bob"],
           "resources": [{"name": f"{n}-basket", "owner": n, "read": f"/rest/basket/{bids[n]}"} for n in ("alice", "bob")],
           "enumeration": {"url": "/rest/user/login", "known_user": list(accts.values())[0].username, "user_key": "email", "pass_key": "password"},
           "registration": {"url": "/api/Users", "json": {"email": "reg-{rand}@bench.test", "password": "Bench#12345", "passwordRepeat": "Bench#12345"}, "privileged": {"role": "admin"}}}
    expect = [("ftp folder listing is browsable", r"dirlist:/ftp"), ("metrics endpoint exposed", r"api:metrics"), ("API docs public", r"exposed:/api-docs"),
              ("basket BOLA (other user's basket)", r"access:bola-confirmed"), ("CORS allows any origin", r"cors:"), ("security headers missing", r"^hdr:"),
              ("token weaknesses", r"^jwt:"), ("DOM XSS proven in browser", r"^xss:runtime"), ("SQL injection (search)", r"probe:sqli:"), ("open redirect (allow-list bypass)", r"probe:redirect"),
              ("admin configuration readable without login", r"access:api-anon:/rest/admin|api:sensitive:/rest/admin"), ("SQL injection on login", r"probe:sqli-login"),
              ("admin registration (mass assignment)", r"access:mass-assignment:registration"), ("sensitive data returned without login", r"api:sensitive")]
    return AuthConfig(list(accts.values()), "", "form", manifest=man, write_approved=True), expect


def crapi(base):
    c = httpx.Client(base_url=base, timeout=30)
    accts, order = [], {}
    for n in ("alice", "bob"):
        email, pw = f"{n}-{uuid.uuid4().hex[:6]}@bench.test", "Bench#123" + uuid.uuid4().hex[:4]
        r = c.post("/identity/api/auth/signup", json={"name": n, "email": email, "number": str(9000000000 + uuid.uuid4().int % 99999999), "password": pw})
        print(f"[setup] signup {n}: HTTP {r.status_code}")
        accts.append(Account(n, email, pw))
        tok = c.post("/identity/api/auth/login", json={"email": email, "password": pw}).json().get("token")
        o = c.post("/workshop/api/shop/orders", json={"product_id": 1, "quantity": 1}, headers={"Authorization": "Bearer " + tok})
        print(f"[setup] order for {n}: HTTP {o.status_code}")
        try:
            order[n] = o.json()["id"]
        except Exception:
            order[n] = None
    res = [{"name": f"{n}-order", "owner": n, "read": f"/workshop/api/shop/orders/{i}"} for n, i in order.items() if i]
    man = {"disposable": True, "identities": ["alice", "bob"], "resources": res}
    if order.get("alice"):
        man["profile"] = {"identity": "alice", "read": f"/workshop/api/shop/orders/{order['alice']}", "write": {"method": "PUT", "url": f"/workshop/api/shop/orders/{order['alice']}"},
                          "unwrap": "order", "base_json": {"product_id": 1}, "safe_field": "quantity", "safe_value": 1, "privileged": {"status": "returned"}}
    cfg = AuthConfig(accts, base + "/identity/api/auth/login", "json", manifest=man if res else None, write_approved=True)
    cfg.json_user_key = "email"
    expect = [("order BOLA (other user's order)", r"access:bola-confirmed:[\w-]+-order:(alice|bob)"), ("orders readable WITHOUT login", r"access:bola-confirmed:.*:anonymous"),
              ("excessive data exposure (other people's e-mail/phone in orders)", r"excessive data exposure"), (".env with database credentials exposed", r"exposed:/\.env"),
              ("token carries role claim", r"^jwt:"), ("security headers missing", r"^hdr:"), ("no lockout on login", r"ratelimit:login"),
              ("order status can be set by the user (mass assignment)", r"access:mass-assignment:status")]
    return cfg, expect


def main(kind, base):
    cfg, expect = {"juice": juice, "crapi": crapi}[kind](base)
    t0 = time.time()
    wa = asyncio.run(WebAuditor(guard(), base, "advanced", crawl={"enabled": True, "max_pages": 40, "max_depth": 3, "max_seconds": 150, "js": True}, auth_cfg=cfg).run())
    print(f"\n===== AEGIS vs {kind} ({base}) - {time.time() - t0:.0f}s, {len(wa.findings)} findings =====")
    print("\nCHECKS RUN:")
    for c in wa.checks:
        print(f"  {c.status:9} {c.id:18} {str(c.detail)[:230]}")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    print("\nFINDINGS (severity / verification / rule / title):")
    for f in sorted(wa.findings, key=lambda f: (order.get(f.severity, 5), f.rule_id)):
        print(f"  {f.severity:8} {str(f.verification):13} {f.rule_id[:60]:60} {f.title[:110]}")
    print("\nKNOWN WEAKNESSES OF THIS TARGET vs WHAT AEGIS REPORTED:")
    hits = 0
    for name, rx in expect:
        ok = any(re.search(rx, f.rule_id + " " + f.title + " " + f.url + " " + (f.evidence or ""), re.I) for f in wa.findings)
        hits += ok
        print(f"  {'FOUND ' if ok else 'missed'}  {name}")
    print(f"\n  SCORE: {hits}/{len(expect)} of the listed known weaknesses were reported (this list is NOT all of the target's flaws)")
    from aegis.remediation import guide_for
    print("\nHOW TO FIX (first steps, per reported item):")
    shown = set()
    for name, rx in expect:
        for f in wa.findings:
            if re.search(rx, f.rule_id + " " + f.title + " " + f.url + " " + (f.evidence or ""), re.I):
                g = guide_for(f.__dict__)
                if g["what"] not in shown:
                    shown.add(g["what"])
                    print(f"  * {name}: {g['steps'][0][:170]}" + (f" | {g['steps'][1][:110]}" if len(g['steps']) > 1 else ""))
                break
    for a in wa.assets:
        if a["type"] == "access_matrix":
            print("\nACCESS MATRIX:", json.dumps(a["matrix"]))
    blob = json.dumps([f.__dict__ for f in wa.findings], default=str)
    leaked = [a.bearer for a in cfg.accounts if a.bearer and a.bearer in blob] + [a.password for a in cfg.accounts if a.password and a.password in blob]
    print("\nSECRET LEAK CHECK:", "LEAK FOUND" if leaked else "no credential or token appears in the findings")
    return 1 if leaked else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2].rstrip("/")))
