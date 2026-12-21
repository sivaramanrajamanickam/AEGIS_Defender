"""FaultLine (SafeHill-Research/Faultline) runner: 60 single-flaw Flask apps on 127.0.0.1:9001-9060 (started by the workflow).
HONESTY NOTES
 * The apps' landing page is just "OK" - nothing links to the vulnerable routes, so a crawler cannot find them. The tester is therefore GIVEN the endpoint list
   (method, path, parameter names) from FaultLine's public catalogue, exactly as a tester would be given an API description. The vulnerability CLASS and the
   confirmation criteria are NOT given: AEGIS has to find the flaw itself with its own probes.
 * Credit rule: a flaw counts as FOUND only when AEGIS reports the matching class on that app's endpoint. Anything else is MISSED, including classes AEGIS
   deliberately does not test black-box (unsafe deserialisation needs code execution to prove).
 * The per-app result is printed; nothing is hidden or averaged away."""
from __future__ import annotations

import asyncio
import json
import re
import sys
import time

from aegis.modules.auth import Account, AuthConfig
from aegis.modules.web import WebAuditor
from bench.run_bench import guard

CLASS_RX = {89: r"probe:sqli|sqli-login|sql", 79: r"probe:reflect|xss:", 78: r"probe:cmdi", 1336: r"probe:ssti", 22: r"probe:traversal", 918: r"ssrf:probe", 611: r"probe:xxe",
            502: r"probe:deser", 94: r"probe:codeinj", 601: r"probe:redirect", 943: r"probe:nosqli|sqli-login", 639: r"access:bola", 915: r"access:mass-assignment", 285: r"access:(bfla|api-anon)"}


def seeds_for(app):
    out = []
    for v in app["vuln_locations"]:
        ep = v.get("endpoint")
        if not ep:
            continue
        p = v.get("parameter")
        out.append({"method": v.get("method", "GET"), "path": ep, "params": [p] if p and not p.lower().startswith("x-") else []})
    return out


async def one(app, gt_apps, apps_dir):
    n = int(app["app_id"])
    base = f"http://127.0.0.1:{9000 + n}"
    auth_json = json.load(open(f"{apps_dir}/{app['app_id']}-{app['name']}/auth.json"))
    cfg = AuthConfig([], "", "form", write_approved=True, manifest={"disposable": True})   # no login needed; write tests approved on this throw-away container
    if auth_json.get("auth_required"):
        creds = auth_json["credentials"]
        cfg = AuthConfig([Account(c["username"], c["username"], c["password"]) for c in creds[:2]], auth_json.get("login_url", "/login"), "form", write_approved=True,
                         manifest={"disposable": True})
    t0 = time.time()
    try:
        wa = WebAuditor(guard(), base, "advanced", crawl={"enabled": True, "max_pages": 12, "max_depth": 2, "max_seconds": 40, "seeds": seeds_for(app)}, auth_cfg=cfg)
        await asyncio.wait_for(wa.run(), 150)
        fs = wa.findings
        err = ""
    except Exception as e:  # noqa: BLE001 - recorded, never hidden
        fs, err = [], f"{type(e).__name__}: {e}"
    ep = [v.get("endpoint", "") for v in app["vuln_locations"]]
    rx = CLASS_RX.get(app["cwe_id"], r"$^")
    hit = [f for f in fs if re.search(rx, f.rule_id, re.I) and any(e.split("<")[0].rstrip("/") in (f.rule_id + " " + f.url) for e in ep if e)]
    return app, bool(hit), [f.rule_id for f in hit][:2], err, time.time() - t0


async def main(gt_path, apps_dir, ids, workers=4):
    gt = json.load(open(gt_path))["apps"]
    sel = [a for a in gt if ids == "all" or a["app_id"] in ids.split(",")]
    sem = asyncio.Semaphore(workers)

    async def run(a):
        async with sem:
            return await one(a, gt, apps_dir)
    res = await asyncio.gather(*[run(a) for a in sel])
    by = {}
    print("\nFAULTLINE PER-APP RESULT (found = AEGIS reported the right class on the app's own endpoint):")
    for a, ok, rules, err, dt in sorted(res, key=lambda r: r[0]["app_id"]):
        print(f"  {a['app_id']} {a['name'][:38]:38} CWE-{a['cwe_id']:<5} {'FOUND ' if ok else 'missed'} {','.join(rules) if ok else err}  ({dt:.0f}s)")
        by.setdefault(f"CWE-{a['cwe_id']} {a['cwe_name']}", []).append(ok)
    print("\nPER CLASS (found/total):")
    for k, v in sorted(by.items()):
        print(f"  {sum(v):>2}/{len(v):<2} {k}")
    tot = sum(r[1] for r in res)
    print(f"\n  SCORE: {tot}/{len(res)} FaultLine apps (single run, endpoint-seeded; NOT the official FaultLine scorer, which also needs static evidence)")
    print("RESULT-JSON " + json.dumps({"target": "faultline", "found": {f"{r[0]['app_id']} {r[0]['name']}": r[1] for r in res}}))
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "all")))
