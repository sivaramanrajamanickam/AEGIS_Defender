"""OWASP-style API Vulnerabilities Challenges (cerberauth/api-vulns-challenges): all 119, each server run twice on this machine only (127.0.0.1).
--vulnerable=true must be reported; --vulnerable=false (the FIXED version of the same API) must NOT be reported, else it is a false alarm. A scan that crashed or was
skipped is 'not tested', never a pass. What is and is not covered is written down in bench/api_manifest.py; the score is always out of 119."""
from __future__ import annotations

import asyncio
import glob
import json
import os
import re
import subprocess  # nosec B404 - fixed docker commands
import sys
import time

from aegis import lint
from aegis.modules.auth import Account, AuthConfig
from aegis.modules.web import WebAuditor
from bench import provenance, scoring
from bench.api_manifest import MANIFEST
from bench.run_bench import guard

NATIVE = os.environ.get("BENCH_NATIVE_BIN", "")       # a folder with the challenge programs already built: used for quick checks without Docker
GO = "GODEBUG=rsa1024min=0"                           # newer Go versions refuse to sign with the deliberately small key of jwt-weak-rsa-key
QUIET = re.compile(r"^(access:|jwt:(?!authz|in-storage)|probe:|cache:|api:unauth|auth:anon)")


async def sh(*a, timeout=600):
    p = await asyncio.create_subprocess_exec(*a, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        o, e = await asyncio.wait_for(p.communicate(), timeout)
    except asyncio.TimeoutError:
        p.kill()
        return 124, "", "timeout"
    return p.returncode, o.decode(errors="replace"), e.decode(errors="replace")


class Server:
    def __init__(self, root, name, vulnerable, port, c):
        self.root, self.name, self.vuln, self.port, self.c = root, name, vulnerable, port, c
        self.box, self.proc = f"apich-{name}-{port}", None

    async def token(self, cmd="jwt"):
        flag = f"--vulnerable={'true' if self.vuln else 'false'}"
        if NATIVE:
            run = ["env", "-C", f"{self.root}/challenges/{self.name}", GO, f"{NATIVE}/{self.name}", cmd]
        else:
            run = ["docker", "run", "--rm", "-e", GO, f"apich/{self.name}", cmd]
        rc, o, e = await sh(*run, flag, timeout=60)
        if rc and "unknown flag" in o + e:                    # some tokens are the same for both copies
            rc, o, e = await sh(*run, timeout=60)
        m = re.search(r"eyJ[\w-]+(\.[\w-]*){4}|eyJ[\w-]+\.[\w-]*\.[\w-]*", o)
        return m.group(0) if rc == 0 and m else ""

    async def __aenter__(self):
        v = "true" if self.vuln else "false"
        if NATIVE:
            self.proc = subprocess.Popen([f"{NATIVE}/{self.name}", "serve", "-p", str(self.port), f"--vulnerable={v}"], cwd=f"{self.root}/challenges/{self.name}", env={**os.environ, "GODEBUG": "rsa1024min=0"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # nosec B603
        else:
            await sh("docker", "rm", "-f", self.box)
            extra = ["-e", f"VULNERABLE={v}", f"apich/{self.name}"] if self.c.get("env") else [f"apich/{self.name}", "serve", f"--vulnerable={v}"]
            files = ["-v", f"{os.path.abspath(self.root)}/challenges/{self.name}/{self.c['folder']}:/{self.c['folder']}:ro"] if self.c.get("folder") else []
            rc, _, e = await sh("docker", "run", "-d", "--memory", "300m", "-e", GO, "--name", self.box, "-p", f"127.0.0.1:{self.port}:{self.c.get('inside', 8080)}", *files, *extra)
            if rc:
                raise RuntimeError(f"not started: {e.strip()[-100:]}")
        for _ in range(40):
            if (await sh("curl", "-sk", "-o", "/dev/null", f"{self.c.get('scheme', 'http')}://127.0.0.1:{self.port}/", timeout=10))[0] == 0:
                return self
            for u in ("http", "https") if self.c.get("grpc") else ():                                  # speaks HTTP/2 only; the fixed copy also wants TLS
                if (await sh("curl", "-sk", "--http2-prior-knowledge", "-o", "/dev/null", f"{u}://127.0.0.1:{self.port}/", timeout=10))[0] == 0:
                    return self
            await asyncio.sleep(0.5)
        await self.__aexit__()                                 # a server that never answered must not keep the port
        raise RuntimeError("not started: no answer")

    async def __aexit__(self, *a):
        if self.proc:
            self.proc.kill()
            self.proc.wait()
        else:
            await sh("docker", "rm", "-f", self.box)


async def scan(srv, c):
    base = f"{c.get('scheme', 'http')}://127.0.0.1:{srv.port}"
    accts = []
    for n, b in enumerate(c.get("bearer", [])):
        tok = await srv.token(b) if b.startswith("jwt") else b
        if not tok:
            raise RuntimeError("no sample token")
        accts.append(Account("admin" if "admin" in b else f"user{n + 1}", "", "", bearer=tok))
    if c.get("oauth"):
        accts.append(Account("client", *c["oauth"][1:]))
    cfg = AuthConfig(accts, base + c["oauth"][0] if c.get("oauth") else "", "oauth" if c.get("oauth") else "form", write_approved=True, manifest={"disposable": True}, allow_invalid_tls=True, token_secret=c.get("secret", ""),
                     foreign_tokens=[await srv.token(c["foreign"])] if c.get("foreign") else [])
    wa = WebAuditor(guard(), base, "advanced", crawl={"enabled": True, "max_pages": 12, "max_depth": 2, "max_seconds": 30, "seeds": c.get("seeds", []), **({"firebase": {"host": base, **{k: v.format(base=base) for k, v in c["firebase"].items()}}} if c.get("firebase") else {})}, auth_cfg=cfg)
    await asyncio.wait_for(wa.run(), 240)
    return wa.findings


async def one(root, name, c, port):
    if c["status"] in ("unsupported", "manual"):
        return name, {"state": scoring.NOT_TESTED if c["status"] == "unsupported" else scoring.MANUAL, "why": c["reason"]}
    if c["status"] == "files":
        bad, good = (sorted(glob.glob(f"{root}/challenges/{name}/{c[k]}")) for k in ("bad", "good"))
        res = {f: lint.check(f)[1] for f in bad + good}
        seen = [f for f in bad if res[f]]
        return name, {"state": scoring.FOUND if bad and len(seen) == len(bad) else scoring.MISSED, "vulnerable": [f"{len(seen)} of {len(bad)} weak documents reported"], "fixed": [os.path.basename(f) for f in good if res[f]]}
    if not NATIVE:
        rc, _, e = await sh("docker", "build", "-q", "-t", f"apich/{name}", "-f", f"{root}/challenges/{name}/Dockerfile", root)
        if rc:
            return name, {"state": scoring.NOT_TESTED, "why": f"build failed: {e.strip()[-120:]}"}
    row = {}
    for mode, vuln in (("vulnerable", True), ("fixed", False)):
        try:
            async with Server(root, name, vuln, port, c) as srv:
                fs = await scan(srv, c)
            if c["status"] == "control":
                row[mode] = [f.rule_id for f in fs if QUIET.search(f.rule_id) and f.severity in ("medium", "high", "critical")]
                continue
            hit = [f for f in fs if re.search(c["expect"], f.rule_id, re.I)]
            if not vuln:                                              # a hint that says "a person must look" is not a false alarm, but it is shown
                row["fixed_hint"] = [f.rule_id for f in hit if str(getattr(f.verification, "value", f.verification)) == "needs_manual"][:2]
                hit = [f for f in hit if f.rule_id not in row["fixed_hint"] and str(getattr(f.verification, "value", f.verification)) != "needs_manual"]
            row[mode] = [f.rule_id for f in hit][:3]
            if vuln:
                row["state"] = scoring.status("", hit) if hit else scoring.MISSED
        except Exception as e:  # noqa: BLE001 - shown, never hidden
            row[f"{mode}_error"] = f"{type(e).__name__}: {str(e)[:120]}"
    if c["status"] == "control":
        bad = sorted(set(row.get("vulnerable", []) + row.get("fixed", [])))
        row = {"control": True, "alarms": bad, "state": "control", "why": row.get("vulnerable_error") or row.get("fixed_error") or ""}
    elif "state" not in row:
        row.update(state=scoring.NOT_TESTED, why=row.get("vulnerable_error", ""))
    return name, row


async def main(root, names="all", workers=4):
    pick = list(MANIFEST) if names == "all" else names.split(",")
    here = sorted(d for d in os.listdir(f"{root}/challenges") if os.path.isdir(f"{root}/challenges/{d}"))
    unknown, gone = sorted(set(here) - set(MANIFEST)), sorted(set(MANIFEST) - set(here))
    if unknown or gone:
        print(f"  NOTE: the collection changed. Not in the manifest yet: {unknown or 'none'}; no longer in the collection: {gone or 'none'}")
    stamp = provenance.Stamp("api-challenges", MANIFEST)
    ports: asyncio.Queue = asyncio.Queue()
    for i in range(int(workers)):
        ports.put_nowait(int(os.environ.get("BENCH_PORT", "8180")) + i)

    async def job(n):
        port = await ports.get()
        t0 = time.time()
        try:
            r = await one(root, n, MANIFEST[n], port)
        finally:
            ports.put_nowait(port)
        d = r[1]
        fixed = "FALSE ALARM " + ",".join(d["fixed"]) if d.get("fixed") else ("clean" + (" (asks a person about " + ",".join(d["fixed_hint"]) + ")" if d.get("fixed_hint") else "")) if "fixed" in d else d.get("fixed_error", "")
        print(f"  {n:40} {d['state']:16} {','.join(d.get('vulnerable', [])) or d.get('why', '')[:110]}" + (f" | fixed copy: {fixed}" if fixed else "") + (f" | alarms on a secure API: {d['alarms'] or 'none'}" if d.get("control") else "")
              + (f"  ({time.time() - t0:.0f}s)" if time.time() - t0 > 1 else ""), flush=True)
        return r
    rows = dict(await asyncio.gather(*[job(n) for n in pick]))
    for n in unknown if names == "all" else []:
        rows[n] = {"state": scoring.NOT_TESTED, "why": "new in the collection"}
    states = {n: r["state"] for n, r in sorted(rows.items()) if r["state"] != "control"}
    controls = {n: r for n, r in rows.items() if r["state"] == "control"}
    fp = [n for n, r in rows.items() if r.get("fixed") or r.get("alarms")]
    tn = [n for n, r in rows.items() if ("fixed" in r and not r["fixed"]) or (r.get("control") and not r["alarms"] and not r["why"])]
    c = scoring.counts(states, len(fp))
    print(f"\n  SCORE: {c['found']} of {len(rows)} challenges found, {c['manual']} need a person, {c['missed']} missed, {c['not_tested']} not tested, {len(controls)} are secure APIs with nothing to find. "
          f"False alarms on fixed or secure copies: {len(fp)} {fp or ''}; quiet on {len(tn)}.")
    for ln in scoring.regress("api-challenges", {n: s == scoring.FOUND for n, s in states.items()}, manual=[n for n, s in states.items() if s == scoring.MANUAL]) if names == "all" else []:
        print("  " + ln)
    out = {"target": "api-challenges", "provenance": stamp.finish(), "counts": c, "challenges_in_collection": len(rows), "states": states, "quiet_on": sorted(tn), "false_alarms": fp, "found": {n: s == scoring.FOUND for n, s in states.items()},
           "details": {n: r for n, r in rows.items()}}
    provenance.save("api-challenges", out)
    print("RESULT-JSON " + json.dumps({k: v for k, v in out.items() if k != "details"}))
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(*sys.argv[1:4])))
