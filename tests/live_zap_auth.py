"""LIVE check (needs Docker + the ZAP image): ZAP must scan AS the logged-in test user and must not press logout/delete.
Runs against AEGIS's own flawed local test app only. Exit code 1 on any failed assertion."""
import asyncio, json, sys, tempfile, threading, time
from http.server import ThreadingHTTPServer

sys.path.insert(0, "tests")
import test_crawl_auth as t                       # the local flawed app
from aegis.db import Store
from aegis.modules.auth import Account, AuthConfig
from aegis.pipeline import register_target, run_scan
from aegis.scope import Authorisation, Scope

zap_hits = []


class Logged(t.App):
    def do_GET(self):
        if not self.headers.get("User-Agent", "").startswith("AEGIS"):
            zap_hits.append((self.path, bool(self._user())))
        super().do_GET()


t.App.sessions = {}
srv = ThreadingHTTPServer(("127.0.0.1", 0), Logged)
threading.Thread(target=srv.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{srv.server_port}"
store = Store(f"sqlite:///{tempfile.mkdtemp()}/z.db")
tid = register_target(store, url, Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=20),
                      Authorisation("Lab", "Live ZAP authenticated check on AEGIS test app", time.time() + 3600, "active_safe"))
sid = asyncio.run(run_scan(store, tid, tools=["zap"], enrich=False, auth_cfg=AuthConfig([Account("user", "alice", "alicepass-9X")]),
                           progress=lambda a, b: print(f"[{a}] {b}", flush=True)))
ex = {e.tool: e for e in store.tool_execs(sid)}["zap"]
print("ZAP status:", ex.status, "|", ex.detail)
print("requests seen from ZAP:", len(zap_hits))
authed = [p for p, ok in zap_hits if ok]
print("signed-in requests from ZAP:", sorted(set(authed))[:15])
bad = []
if ex.status not in ("ok",): bad.append(f"ZAP did not run ok: {ex.status} {ex.detail}")
if "signed in as 'user'" not in ex.detail: bad.append("ZAP was not given a login")
if not any(p.startswith(("/dashboard", "/account")) for p in authed): bad.append("ZAP never reached a page that needs login while signed in")
if any(p.startswith(("/logout", "/delete")) for p, _ in zap_hits): bad.append("ZAP requested a logout/delete link")
cookie = [k for k in t.App.sessions]
if "alicepass-9X" in (ex.raw_output or ""): bad.append("password found in stored ZAP output")
print("FAILED: " + "; ".join(bad) if bad else "OK: ZAP scanned as the signed-in user and avoided logout/delete")
sys.exit(1 if bad else 0)
