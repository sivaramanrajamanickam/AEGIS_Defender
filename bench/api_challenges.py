"""OWASP-style API Vulnerabilities Challenges (cerberauth/api-vulns-challenges) differential benchmark.
Every challenge server runs twice, in Docker on this machine only (127.0.0.1): --vulnerable=true must be reported (TP, else FN) and --vulnerable=false (the FIXED
version of the same API) must NOT be reported (else FP). Only when the scan of the fixed copy completed without error does it count as a true negative: a scan that
crashed or was skipped is shown as 'not tested', never as a pass.
The endpoint list is taken from each challenge's README (like an API description). The expected finding family is NOT given to AEGIS."""
from __future__ import annotations

import asyncio
import json
import re
import subprocess
import sys
import time

from aegis.modules.auth import Account, AuthConfig
from aegis.modules.web import WebAuditor
from bench.run_bench import guard

G = lambda p, *a: {"method": "GET", "path": p, "params": list(a)}      # noqa: E731
P = lambda p, *a: {"method": "POST", "path": p, "params": list(a)}     # noqa: E731
CH = {
    "injection-sql-error-based": ([G("/users", "name"), P("/search", "name")], r"probe:sqli"),
    "injection-command-reflected": ([G("/ping", "host")], r"probe:cmdi"),
    "open-redirect": ([G("/login", "redirect_uri"), G("/logout", "next")], r"probe:redirect"),
    "injection-xxe": ([P("/contact")], r"probe:xxe"),
    "injection-crlf-response-splitting": ([G("/locale", "lang")], r"probe:crlf"),
    "ssrf-oast": ([G("/import", "url"), P("/import", "url")], r"ssrf:probe"),
    "cors-weak-origin-validation": ([G(f"/cors/{x}") for x in ("wildcard", "reflection", "null-origin", "suffix-match", "prefix-match", "wildcard-credentials")], r"cors:(reflect|null|suffix|prefix|wildcard)"),
    "http-trace-track-enabled": ([], r"methods:trace"),
    "rate-limit-missing": ([P("/login", "username", "password"), P("/reset-password", "email"), P("/verify-otp", "code")], r"ratelimit:login"),
    "graphql-misconfigurations": ([], r"graphql:"),
    "http-weak-security-headers": ([G(f"/{x}") for x in ("csp-unsafe-inline", "hsts-short-max-age", "permissions-policy-missing", "referrer-policy-unsafe-url")], r"hdr:(csp-unsafe-inline|referrer-policy-unsafe|hsts-short|permissions-policy-missing):/(csp-unsafe-inline|hsts-short-max-age|permissions-policy-missing|referrer-policy-unsafe-url)"),
    "verbose-errors-version-disclosure": ([G("/users"), G("/users/abc")], r"generator|stack|verbose|version|trace"),
    "response-sensitive-data-exposure": ([G("/users/1"), G("/config")], r"api:sensitive|sensitive"),
    "exposed-files-base-path": ([G("/api/v1/items")], r"exposed:.*(\.env|\.bak|actuator|heapdump)|dirlist"),
    "auth-unauthenticated-endpoint": ([G("/account")], r"access:api-anon"),
}


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, **k)


async def scan(base, seeds):
    cfg = AuthConfig([], "", "form", write_approved=True, manifest={"disposable": True})
    wa = WebAuditor(guard(), base, "advanced", crawl={"enabled": True, "max_pages": 12, "max_depth": 2, "max_seconds": 40, "seeds": seeds}, auth_cfg=cfg)
    await asyncio.wait_for(wa.run(), 200)
    return wa.findings


def up(name, vulnerable, port):
    sh("docker", "rm", "-f", f"apich-{name}")
    r = sh("docker", "run", "-d", "--name", f"apich-{name}", "-p", f"127.0.0.1:{port}:8080", f"apich/{name}", "serve", f"--vulnerable={'true' if vulnerable else 'false'}")
    if r.returncode:
        return False
    for _ in range(30):
        if sh("curl", "-s", "-o", "/dev/null", f"http://127.0.0.1:{port}/").returncode == 0:
            return True
        time.sleep(1)
    return False


def main(root, names):
    results = {}
    for name in names:
        seeds, rx = CH[name]
        b = sh("docker", "build", "-q", "-t", f"apich/{name}", "-f", f"{root}/challenges/{name}/Dockerfile", root)
        if b.returncode:
            print(f"  {name:38} BUILD FAILED (not tested): {b.stderr.strip()[-150:]}")
            results[name] = {"built": False}
            continue
        row = {"built": True}
        for mode, vuln in (("vulnerable", True), ("fixed", False)):
            if not up(name, vuln, 8180):
                row[mode] = "not started"
                continue
            try:
                fs = asyncio.run(scan("http://127.0.0.1:8180", seeds))
                hit = [f.rule_id for f in fs if re.search(rx, f.rule_id + " " + f.title, re.I)]
                row[mode] = {"hit": bool(hit), "rules": hit[:3]}
            except Exception as e:  # noqa: BLE001 - shown, never hidden
                row[mode] = f"scan error {type(e).__name__}: {e}"
            finally:
                sh("docker", "rm", "-f", f"apich-{name}")
        results[name] = row
        v, f = row.get("vulnerable"), row.get("fixed")
        tp = isinstance(v, dict) and v["hit"]
        fp = isinstance(f, dict) and f["hit"]
        tn = isinstance(f, dict) and not f["hit"]
        print(f"  {name:38} vulnerable: {'FOUND ' if tp else 'missed' if isinstance(v, dict) else v}  fixed: {'FALSE ALARM' if fp else 'clean' if tn else f}  {(f if fp else v).get('rules', '') if isinstance(f if fp else v, dict) else ''}")
    tp = sum(1 for r in results.values() if isinstance(r.get("vulnerable"), dict) and r["vulnerable"]["hit"])
    fn = sum(1 for r in results.values() if isinstance(r.get("vulnerable"), dict) and not r["vulnerable"]["hit"])
    fp = sum(1 for r in results.values() if isinstance(r.get("fixed"), dict) and r["fixed"]["hit"])
    tn = sum(1 for r in results.values() if isinstance(r.get("fixed"), dict) and not r["fixed"]["hit"])
    nt = sum(1 for r in results.values() if not (isinstance(r.get("vulnerable"), dict) and isinstance(r.get("fixed"), dict)))
    print(f"\n  TP {tp}  FN {fn}  FP {fp}  TN {tn}  not-tested {nt}   (recall {tp / max(tp + fn, 1):.0%}, precision {tp / max(tp + fp, 1):.0%})")
    print("RESULT-JSON " + json.dumps({"target": "api-challenges", "found": {n: bool(isinstance(r.get('vulnerable'), dict) and r['vulnerable']['hit']) for n, r in results.items()}}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2].split(",") if len(sys.argv) > 2 and sys.argv[2] != "all" else list(CH)))
