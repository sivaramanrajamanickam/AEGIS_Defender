"""Live end-to-end run of the REAL scanners against AEGIS's own local test server and repo (never external hosts).
Run by .github/workflows/live-tools.yml. Prints a status table and exits non-zero if an adapter that should work did not."""
import asyncio, json, os, sys, tempfile, time
sys.path.insert(0, os.getcwd())
from tests.conftest import serve, Weak
from aegis.db import Store
from aegis.pipeline import register_target, run_scan
from aegis.scope import Authorisation, Scope

srv = serve(Weak)
store = Store(f"sqlite:///{tempfile.mkdtemp()}/live.db")
tid = register_target(store, f"http://127.0.0.1:{srv.server_port}", Scope(["127.0.0.1"], allow_private_ips=True, max_rps=50),
                      Authorisation("AEGIS CI", "Own local test server, CI live-tool verification", time.time() + 3600, "active_safe"))
want = os.environ.get("WANT", "nmap,nuclei,zap,semgrep,gitleaks,trivy,katana,gau,waybackurls").split(",")
sid = asyncio.run(run_scan(store, tid, tools=want, repo=os.getcwd(), enrich=False, max_parallel=2,
                           progress=lambda t, m: print(f"[{t}] {m}", flush=True)))
bad = []
print("\n%-10s %-12s %-9s %s" % ("tool", "status", "findings", "detail"))
for t in store.tool_execs(sid):
    print("%-10s %-12s %-9s %s" % (t.tool, t.status, t.findings, (t.detail or "")[:160]))
    if t.tool in want and t.status == "ok" and t.findings == 0 and t.tool in ("zap", "nuclei", "semgrep"):
        print(f"--- {t.tool}: 0 findings on a deliberately weak target; raw output ---\nreport_file_present={'--- file ---' in (t.raw_output or '')}\nTAIL:\n{(t.raw_output or '')[-1800:]}\n---")
    if t.tool in want and t.status not in ("ok",):
        bad.append(t.tool)
print("\nFAILED ADAPTERS:", bad or "none")
sys.exit(1 if bad else 0)
