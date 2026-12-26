"""FaultLine (SafeHill-Research/Faultline) runner: 60 single-flaw Flask apps on 127.0.0.1:9001-9060 (started by the workflow).
HONESTY NOTES
 * The apps' landing page is just "OK" - nothing links to the vulnerable routes, so a crawler cannot find them. The tester is therefore GIVEN the endpoint list
   (method, path, parameter names) from FaultLine's public catalogue, exactly as a tester would be given an API description. The vulnerability CLASS and the
   confirmation criteria are NOT given: AEGIS has to find the flaw itself with its own probes.
 * Credit rule: a flaw counts as FOUND only when AEGIS reports the matching class on that app's endpoint. Anything else is MISSED, including classes AEGIS
   deliberately does not test black-box (unsafe deserialisation needs code execution to prove).
 * Two ways to run it, scored separately and never mixed:
     catalogue  the original rule: only the endpoints named in the catalogue. For two-step flaws the catalogue names only the page where the damage shows,
                not the form that starts it, so those apps cannot be solved this way by any tester.
     routes     every app's complete route list (method, path, parameter names) read from its source, like an OpenAPI export. Still no hint about flaws.
 * Results AEGIS itself marks 'a person must check' are counted as MANUAL, not as found.
 * The per-app result is printed; nothing is hidden or averaged away."""
from __future__ import annotations

import ast
import asyncio
import json
import re
import sys
import time

from aegis.modules.auth import Account, AuthConfig
from aegis.modules.web import WebAuditor
from bench import provenance, scoring
from bench.run_bench import guard

CLASS_RX = {89: r"probe:sqli|sqli-login|sql", 79: r"probe:reflect|probe:stored|xss:", 78: r"probe:cmdi", 1336: r"probe:ssti", 22: r"probe:traversal", 918: r"ssrf:probe", 611: r"probe:xxe",
            502: r"probe:deser", 94: r"probe:codeinj", 601: r"probe:redirect", 943: r"probe:nosqli|sqli-login", 639: r"access:bola", 915: r"access:mass-assignment", 285: r"access:(bfla|api-anon)"}
TWO_STEP = re.compile(r"probe:stored|second-order")
INCONCLUSIVE = {22: r"inconclusive:archive"}


def seeds_for(app):
    out = []
    for v in app["vuln_locations"]:
        ep = v.get("endpoint")
        if not ep:
            continue
        p = v.get("parameter")
        out.append({"method": v.get("method", "GET"), "path": ep, "params": [p] if p else []})
    return out


def route_list(src: str) -> list[dict]:
    """Flask routes of one app with the parameter names its code reads. Structure only: nothing about what is wrong with them."""
    out = []
    for fn in [n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef)]:
        for d in fn.decorator_list:
            if not (isinstance(d, ast.Call) and getattr(d.func, "attr", "") == "route" and d.args):
                continue
            path = d.args[0].value
            if path in ("/", "/health"):
                continue
            methods = next(([e.value for e in k.value.elts] for k in d.keywords if k.arg == "methods"), ["GET"])
            names = {"args": [], "form": [], "json": [], "cookies": [], "headers": []}
            body = ast.unparse(fn)
            for kind, rx in (("args", r"request\.args\.get(?:list)?\('([\w-]+)'"), ("form", r"request\.form\.get\('([\w-]+)'"), ("cookies", r"request\.cookies\.get\('([\w-]+)'"), ("headers", r"request\.headers\.get\('([\w-]+)'"),
                             ("json", r"data\.get\('([\w-]+)'")):
                names[kind] = list(dict.fromkeys(re.findall(rx, body)))
            for m in methods:
                out.append({"method": m, "path": path, "params": (names["args"] if m == "GET" else names["form"] + names["json"] or names["args"]) + names["headers"], "cookies": names["cookies"]})
    return out


async def one(app, gt_apps, apps_dir, mode="catalogue"):
    n = int(app["app_id"])
    base = f"http://127.0.0.1:{9000 + n}"
    auth_json = json.load(open(f"{apps_dir}/{app['app_id']}-{app['name']}/auth.json"))
    cfg = AuthConfig([], "", "form", write_approved=True, manifest={"disposable": True})   # no login needed; write tests approved on this throw-away container
    if auth_json.get("auth_required"):
        creds = auth_json["credentials"]
        cfg = AuthConfig([Account(c["username"], c["username"], c["password"]) for c in creds[:3]], base + auth_json.get("login_url", "/login"), "form", write_approved=True,
                         manifest={"disposable": True})
    seeds = seeds_for(app) if mode == "catalogue" else route_list(open(f"{apps_dir}/{app['app_id']}-{app['name']}/app.py", encoding="utf-8").read())
    t0 = time.time()
    try:
        wa = WebAuditor(guard(), base, "advanced", crawl={"enabled": True, "max_pages": 12, "max_depth": 2, "max_seconds": 40, "js": True, "seeds": seeds}, auth_cfg=cfg)
        await asyncio.wait_for(wa.run(), 280)
        fs = wa.findings
        err = "the app did not answer" if any(f.rule_id == "coverage:unreachable" for f in fs) else ""
    except Exception as e:  # noqa: BLE001 - recorded, never hidden
        fs, err = [], f"{type(e).__name__}: {e}"
    ep = [v.get("endpoint", "") for v in app["vuln_locations"]]
    rx = CLASS_RX.get(app["cwe_id"], r"$^")
    hit = [f for f in fs if re.search(rx, f.rule_id, re.I) and any(e.split("<")[0].rstrip("/") in (f.rule_id + " " + f.url + (" " + (f.evidence or "") if TWO_STEP.search(f.rule_id) else "")) for e in ep if e)]   # two-step flaws: the catalogue names the page where the damage shows; AEGIS names it in the evidence
    state = scoring.status(r"", hit) if hit else scoring.MISSED
    if state == scoring.MISSED and err:
        state = scoring.NOT_TESTED
    if state == scoring.MISSED and app["cwe_id"] in INCONCLUSIVE and any(re.search(INCONCLUSIVE[app["cwe_id"]], f.rule_id) for f in fs):
        state = scoring.MANUAL
    if state == scoring.MISSED:                                     # why: what each engine says it did, so that a miss can be explained and not guessed at
        steps = [c for c in getattr(wa, "checks", []) if c.id in ("crawl", "param-probes", "stateful", "multi-step", "every-mode")] if not err else []
        print(f"  why {app['app_id']}: " + " | ".join(f"{c.id} {c.status}: {c.detail[:300]}" for c in steps))
    return app, state, [f.rule_id for f in hit][:2], err, time.time() - t0


async def main(gt_path, apps_dir, ids, mode="catalogue", workers=4):
    gt = json.load(open(gt_path))["apps"]
    sel = [a for a in gt if ids == "all" or a["app_id"] in ids.split(",")]
    name = "faultline" if mode == "catalogue" else f"faultline-{mode}"
    stamp = provenance.Stamp(name, [(a["app_id"], a["cwe_id"], CLASS_RX.get(a["cwe_id"], ""), mode) for a in sel])
    sem = asyncio.Semaphore(workers)

    async def run(a):
        async with sem:
            return await one(a, gt, apps_dir, mode)
    res = sorted(await asyncio.gather(*[run(a) for a in sel]), key=lambda r: r[0]["app_id"])
    by, states = {}, {}
    print(f"\nFAULTLINE PER-APP RESULT, endpoint list: {mode} (found = AEGIS reported the right class on the app's own endpoint):")
    for a, st, rules, err, dt in res:
        states[f"{a['app_id']} {a['name']}"] = st
        print(f"  {a['app_id']} {a['name'][:38]:38} CWE-{a['cwe_id']:<5} {st:15} {','.join(rules) or err}  ({dt:.0f}s)")
        by.setdefault(f"CWE-{a['cwe_id']} {a['cwe_name']}", []).append(st == scoring.FOUND)
    print("\nPER CLASS (found/total):")
    for k, v in sorted(by.items()):
        print(f"  {sum(v):>2}/{len(v):<2} {k}")
    c = scoring.counts(states)
    print(f"\n  SCORE: {c['found']}/{c['total']} FaultLine apps found, {c['manual']} need a person, {c['missed']} missed, {c['not_tested']} not tested (endpoint list: {mode}; single run; NOT the official FaultLine scorer)")
    found = {k: v == scoring.FOUND for k, v in states.items()}
    for ln in scoring.regress(name, found, manual=[k for k, v in states.items() if v == scoring.MANUAL]) if ids == "all" else []:
        print("  " + ln)
    out = {"target": name, "provenance": stamp.finish(), "counts": c, "states": states, "found": found}
    provenance.save(name, out)
    print("RESULT-JSON " + json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(*sys.argv[1:3], sys.argv[3] if len(sys.argv) > 3 else "all", sys.argv[4] if len(sys.argv) > 4 else "catalogue")))
