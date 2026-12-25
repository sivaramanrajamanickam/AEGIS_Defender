"""Real vulnerable software for entries on CISA's list: starts the public container (vulhub), lets AEGIS look, throws the container away.

Safety: every container listens on 127.0.0.1 only, one at a time, on a throw-away GitHub machine; nothing here may be pointed at another computer.
Each entry can be found in two ways, counted separately:
  test      AEGIS' known-exploited tests (nuclei) or its own checks got the tell-tale answer from the running program
  named     AEGIS names the program and lists the entry, but the program hides its version: a person has to compare it (counted apart, never as found)
  version   AEGIS read the version the program shows and it is on the affected list
Control: the same tests run against a plain, healthy web server and must stay silent.

Usage: python -m bench.kev_real <vulhub> <nuclei-templates> <shard> <shards>      |  python -m bench.kev_real merge <folder with results>"""
from __future__ import annotations

import asyncio
import json
import os
import re
import socket
import subprocess  # nosec B404 - fixed docker commands
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import yaml

from aegis import intel, kev
from aegis.adapters.tools import NucleiKev, Nmap
from aegis.modules.auth import AuthConfig
from aegis.modules.web import WebAuditor
from bench import provenance
from bench.run_bench import guard

DEBUG_PORTS = {5005, 4000}


def catalogue(vulhub: str, templates: str) -> dict[str, dict]:
    listed, out, tpl = kev.pack()["cves"], {}, {}
    for d, _, fs in os.walk(templates):
        for f in fs:
            m = re.match(r"(?i)(CVE-\d{4}-\d+)\.ya?ml$", f)
            if m:
                tpl[m.group(1).upper()] = os.path.relpath(d, templates).split(os.sep)[0]
    for d, _, fs in sorted(os.walk(vulhub)):
        m = re.fullmatch(r"CVE-\d{4}-\d+", os.path.basename(d))
        if m and m.group(0) in listed and any(f.startswith("docker-compose") for f in fs):
            out[m.group(0)] = {"dir": d, "kind": tpl.get(m.group(0), "")}
    return dict(sorted(out.items()))


def sh(*a, cwd=None, timeout=900):
    try:
        return subprocess.run(a, cwd=cwd, capture_output=True, text=True, timeout=timeout)  # nosec B603
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(a, 124, "", "timeout")


def private_compose(d: str) -> list[int]:
    """Copy of the compose file in which every port is bound to this machine only and debug ports are closed."""
    src = next(Path(d) / f for f in ("docker-compose.yml", "docker-compose.yaml") if (Path(d) / f).exists())
    doc, ports = yaml.safe_load(src.read_text(encoding="utf-8")), []
    for s in doc["services"].values():
        keep = []
        for p in s.get("ports", []):
            nums = str(p).split("/")[0].split(":")
            host, inner = int(nums[-2] if len(nums) > 1 else nums[-1]), int(nums[-1])
            if inner in DEBUG_PORTS:
                continue
            keep.append(f"127.0.0.1:{host}:{inner}" + ("/udp" if str(p).endswith("/udp") else ""))
            ports.append(host)
        s.setdefault("ulimits", {"nofile": 65536})                    # some older Java programs never start when the machine allows a billion open files
        if s.pop("ports", None) is not None and keep:
            s["ports"] = keep
    (Path(d) / "aegis-lab.yml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    return ports


def answers(port: int, ready: bool = False) -> str:
    """'http' / 'https' / 'tcp' / ''"""
    for scheme in ("https", "http"):
        try:
            import ssl
            ctx = ssl._create_unverified_context() if scheme == "https" else None           # nosec B323 - our own container on 127.0.0.1
            urllib.request.urlopen(f"{scheme}://127.0.0.1:{port}/", timeout=5, context=ctx)  # nosec B310
            return scheme
        except urllib.error.HTTPError as e:
            if e.code < 500 or not ready:                  # an error page still is a website; while waiting for the start it means "not ready yet"
                return scheme
        except Exception:  # noqa: BLE001 - not this protocol, or not ready
            continue
    try:
        socket.create_connection(("127.0.0.1", port), 3).close()
        return "tcp"
    except OSError:
        return ""


def entry_pages(d: str, port: int) -> list[dict]:
    """The addresses the program's own notes tell a user to open (an operator would name them too): these programs often have no home page."""
    f = Path(d) / "README.md"
    text = f.read_text(encoding="utf-8") if f.exists() else ""
    found = re.findall(r"https?://(?:your-ip|localhost|127\.0\.0\.1)(?::(\d+))?(/[\w./\-]+)", text)
    found += [("", "/" + n) for n in re.findall(r"(?m)^ *- ([\w-]+\.(?:cgi|php|jsp|action))$", text)]
    return [{"method": "GET", "path": p.rstrip(".")} for p in dict.fromkeys(p for n, p in found if not n or int(n) == port)][:6]


async def look(cve: str, ports: list[int], folder: str = "", scan: bool = True) -> dict:
    row = {"test": False, "version": False, "named": False, "advice": "", "notes": []}
    kinds = {p: answers(p) for p in ports}
    for port, kind in kinds.items():
        if not kind:
            continue
        ad = NucleiKev()
        ad.writes = True                                          # our own throw-away container
        ad.only, ad.timeout = (cve,), 240
        r = await ad.run(f"{kind}://127.0.0.1:{port}" if kind != "tcp" else f"127.0.0.1:{port}", rps=20, profile="advanced")
        if r.status != "ok":
            row["notes"].append(f"{port}: {r.status} {r.detail[:80]}")
        if any(cve in f.cve or cve.lower() in f.rule_id.lower() for f in r.findings):
            row["test"] = True
        if scan and kind in ("tcp", "https") and not row["test"]:     # read the greeting and the encryption of the service
            nm = Nmap()
            nm.ports, nm.timeout = str(port), 120
            r = await nm.run("127.0.0.1", rps=20, profile="advanced")
            if any(cve in f.cve for f in r.findings):
                row["test"] = True
            if r.status != "ok":
                row["notes"].append(f"{port}: nmap {r.status} {r.detail[:60]}")
            hit = next((f for f in intel.kev_stack_findings(r.assets, [], [], "127.0.0.1") if cve in f.cve and f.rule_id.startswith("kev-version")), None)
            if hit:
                row["version"], row["advice"] = True, next((x for x in hit.remediation.splitlines() if x.startswith(cve)), "")
        if scan and kind != "tcp" and not row["test"]:
            wa = WebAuditor(guard(), f"{kind}://127.0.0.1:{port}", "advanced", auth_cfg=AuthConfig([], "", "form", write_approved=True, manifest={"disposable": True}), crawl={"seeds": entry_pages(folder, port), "max_pages": 25})
            try:
                try:
                    await asyncio.wait_for(wa.run(), 420)
                except asyncio.TimeoutError:                              # what was read before the limit still counts
                    row["notes"].append(f"{port}: page scan stopped at 7 minutes")
                fs = intel.kev_stack_findings(wa.assets, wa.findings, [], "127.0.0.1")
                if any(cve in f.cve for f in wa.findings if f.source.startswith("aegis-") and not f.rule_id.startswith("kev-version")):
                    row["test"] = True
                row["named"] = row["named"] or any(cve in f.cve and f.verification == "needs_manual" for f in fs)
                hit = next((f for f in fs if cve in f.cve and f.rule_id.startswith("kev-version")), None)
                if hit:
                    row["version"], row["advice"] = True, next((x for x in hit.remediation.splitlines() if x.startswith(cve)), "")
            except Exception as e:  # noqa: BLE001 - shown
                row["notes"].append(f"{port}: page scan {type(e).__name__}")
        if row["test"]:
            break
    e = kev.pack()["cves"][cve]
    row["advice"] = row["advice"] or (kev.advice(cve, *e["rules"][0][1:3]) if e["rules"] else "")
    return row


async def one(cve: str, c: dict) -> dict:
    t0 = time.time()
    ports = private_compose(c["dir"])
    dc = ["docker", "compose", "-p", "aegislab", "-f", "aegis-lab.yml"]
    try:
        up = sh(*dc, "up", "-d", "--quiet-pull", cwd=c["dir"], timeout=700)
        if up.returncode:
            return {"state": "not_tested", "why": "container did not start: " + up.stderr.strip()[-160:]}
        end = time.time() + 240
        while time.time() < end and not any(answers(p, ready=True) in ("http", "https") for p in ports) and not (time.time() > end - 180 and any(answers(p) for p in ports)):
            await asyncio.sleep(4)
        if not any(answers(p) for p in ports):
            return {"state": "not_tested", "why": "the program never answered", "log": sh(*dc, "logs", "--tail", "4", cwd=c["dir"]).stdout[-300:]}
        row = {}
        for wait in (10, 60):                                      # large Java programs need a while after the first answer
            await asyncio.sleep(wait)
            new = await look(cve, ports, c["dir"], scan=not row.get("version"))
            row = {**new, "version": new["version"] or row.get("version", False), "named": new["named"] or row.get("named", False), "advice": new["advice"] or row.get("advice", "")}
            if row["test"]:
                break
        return {"state": "found" if row["test"] or row["version"] else "needs_person" if row.get("named") else "missed", **row, "test_kind": c["kind"] or "none exists"}
    finally:
        sh(*dc, "down", "-v", "--remove-orphans", "--rmi", "all", cwd=c["dir"], timeout=200)
        print(f"  [{cve}: {time.time() - t0:.0f}s]", flush=True)


async def control() -> list[str]:
    sh("docker", "run", "-d", "--rm", "--name", "aegis-clean", "-p", "127.0.0.1:8099:80", "nginx:stable-alpine")
    await asyncio.sleep(4)
    try:
        ad = NucleiKev()
        ad.writes = True                                          # our own throw-away container
        ad.timeout = 600
        r = await ad.run("http://127.0.0.1:8099", rps=60, profile="advanced")
        return [f"control run {r.status}: {r.detail}"] if r.status != "ok" else [f.rule_id for f in r.findings if f.cve]
    finally:
        sh("docker", "rm", "-f", "aegis-clean")


async def main(vulhub, templates, shard="0", shards="1", only=""):
    allc = catalogue(vulhub, templates)
    pick = {c: v for i, (c, v) in enumerate((c, v) for c, v in allc.items() if not only or c in only.split(",")) if i % int(shards) == int(shard)}
    os.environ.setdefault("BENCH_TARGET_VERSION", "vulhub " + (sh("git", "-C", vulhub, "rev-parse", "--short", "HEAD").stdout.strip() or "?") + ", tests " + (sh("git", "-C", templates, "rev-parse", "--short", "HEAD").stdout.strip() or "?"))
    stamp = provenance.Stamp(f"kev-real-{shard}", sorted(allc))
    rows = {}
    for cve, c in pick.items():
        try:
            rows[cve] = await one(cve, c)
        except Exception as e:  # noqa: BLE001 - shown
            rows[cve] = {"state": "not_tested", "why": f"{type(e).__name__}: {e}"[:200]}
        r = rows[cve]
        print(f"  {cve:16} {r['state']:10} {'test ' if r.get('test') else ''}{'version ' if r.get('version') else ''}{r.get('why', '')}{' '.join(r.get('notes', []))}", flush=True)
    alarms = await control() if shard == "0" else None
    if alarms is not None:
        print(f"  healthy web server: {alarms or 'silent (good)'}")
    Path("bench-out").mkdir(exist_ok=True)
    Path(f"bench-out/kev-real-{shard}.json").write_text(json.dumps({"provenance": stamp.finish(), "rows": rows, "control": alarms}, indent=1), encoding="utf-8")
    return 0


def merge(folder: str) -> int:
    rows, prov, alarms = {}, {}, None
    for f in sorted(Path(folder).rglob("kev-real-*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        rows.update(d["rows"])
        prov = d["provenance"]
        alarms = d["control"] if d["control"] is not None else alarms
    n = lambda k: sum(1 for r in rows.values() if r.get(k))         # noqa: E731
    st = lambda s: sum(1 for r in rows.values() if r["state"] == s)      # noqa: E731
    line = (f"{st('found')} of {len(rows)} real vulnerable programs recognised ({n('test')} by a real test, {n('version')} by the version they show), {st('needs_person')} named with a list for a person to check (the program hides its version), {st('missed')} missed, {st('not_tested')} could not be started. "
            f"Healthy web server: {'silent' if alarms == [] else alarms}.")
    md = ["# CISA entries tested on real vulnerable software", "", line, "", "`" + provenance.line(prov) + "`" if prov else "", "", "| Entry | Flaw | Result | How | What to do |", "|---|---|---|---|---|"]
    for c, r in sorted(rows.items()):
        how = " + ".join(k for k in ("test", "version") if r.get(k)) or r.get("why", "")[:90].replace("|", "/").replace("\n", " ") or ("no ready-made test exists" if r.get("test_kind") == "none exists" else "")
        md.append(f"| {c} | {kev.pack()['cves'][c]['name'].replace('|', '/')} | {r['state'].replace('_', ' ')} | {how} | {r.get('advice', '').split(': ', 1)[-1].split('. CISA says')[0].replace('|', '/')} |")
    print("\n".join(md))
    Path("bench-out").mkdir(exist_ok=True)
    Path("bench-out/kev-real.json").write_text(json.dumps({"summary": line, "provenance": prov, "rows": rows, "control": alarms}, indent=1), encoding="utf-8")
    Path("docs/KEV_REAL_SOFTWARE.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(merge(sys.argv[2]) if sys.argv[1] == "merge" else asyncio.run(main(*sys.argv[1:6])))
