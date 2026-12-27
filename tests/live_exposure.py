"""Live proof with the real programs and the real outside services (run by live-tools.yml, not by pytest). Targets: a throw-away site on this machine, and look-ups about scanme.nmap.org,
a host that the Nmap project offers for tests. Nothing is sent to scanme.nmap.org itself."""
import asyncio
import subprocess
import sys
import time
from pathlib import Path

from aegis import exploits, leaks, vulns
from aegis.adapters import ADAPTERS

bad = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name, "|", str(detail)[:400], flush=True)
    if not ok:
        bad.append(name)


async def tool(tid, port=8801, **k):
    a = ADAPTERS[tid]()
    for x, y in k.items():
        setattr(a, x, y)
    return await a.run("127.0.0.1" if a.kind == "domain" else f"http://127.0.0.1:{port}", rps=20, profile="advanced")


async def main():
    base = "http://127.0.0.1:8801/"
    gb, wild, sq, xs, nm = await asyncio.gather(tool("gobuster"), tool("gobuster", 8802), tool("sqlmap", addresses=[base + "book?id=1", base + "safe?w=1"]), tool("xsstrike", addresses=[base + "find?q=red", base + "safe?w=1"], timeout=90), tool("nmap", ports="2121,2222,3333"))
    check("gobuster finds the hidden page and the backup, nothing else", sorted(x["value"].rsplit("/", 1)[1] for x in gb.assets) == ["admin", "backup.sql"], gb.assets or gb.detail)
    check("gobuster says INCONCLUSIVE on a site that answers everything", not wild.assets and "INCONCLUSIVE" in wild.detail, wild.detail)
    check("sqlmap proves the hole and leaves the safe page alone", [f.url for f in sq.findings] == [base + "book?id=1"], sq.detail or [f.title for f in sq.findings])
    check("XSStrike finds the script hole and leaves the safe page alone", [f.rule_id for f in xs.findings] == ["xsstrike:/find:q"], xs.detail)
    items, hidden = vulns.port_stack(nm.assets)
    check("nmap reads two versions and names the silent port", len(items) == 2 and len(hidden) == 1, [i["name"] for i in items] + hidden)
    fs, st = await vulns.nvd_findings(items, "127.0.0.1", base)
    check("NVD answers for the versions behind the ports", st["failed"] == 0 and len(fs) == 2, [f.title for f in fs] + st["errors"])
    exploits.enrich(fs)
    check("ready-made attack code is linked", any("Metasploit module exploit/unix/ftp/vsftpd_234_backdoor" in f.evidence for f in fs), [f.evidence[-200:] for f in fs])
    _, assets, log = await leaks.look("scanme.nmap.org")
    for x in log:                                         # outside services are sometimes down: that must be said, it is no fault of AEGIS
        print(("PASS " if x["status"] == "ok" else "WARN ") + x["source"], "|", x["detail"], flush=True)
    check("at least two of three public sources answered", sum(x["status"] == "ok" for x in log) >= 2, len(assets))


site = Path(__file__).parent / "fixtures" / "exposure_site.py"
procs = [subprocess.Popen([sys.executable, str(site), *a]) for a in (["8801"], ["8802", "c"])]
try:
    time.sleep(1.5)
    asyncio.run(main())
finally:
    for p in procs:
        p.terminate()
print(f"{len(bad)} failed: {bad}" if bad else "all passed")
sys.exit(bool(bad))
