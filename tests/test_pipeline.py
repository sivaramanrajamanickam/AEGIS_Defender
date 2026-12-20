import asyncio, json, time
import pytest
from aegis import report
from aegis.pipeline import register_target, run_scan, resume_scan
from aegis.scope import Authorisation, Scope, ScopeError

def reg(store, url, profile="active_safe", **kw):
    sc = Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=500)
    au = Authorisation("Client Ltd", "Permission ref LAB-1 2026-12-20", time.time() + 3600, profile)
    return register_target(store, url, sc, au)

def test_end_to_end_and_reports(store, weak_url):
    tid = reg(store, weak_url)
    sid = asyncio.run(run_scan(store, tid, tools=["nmap", "zap", "semgrep"], enrich=False))
    fs = store.findings(sid)
    assert any(f["rule_id"] == "exposed:/.env" for f in fs)
    ex = {t.tool: t for t in store.tool_execs(sid)}
    assert ex["aegis-web"].status == "ok"
    # tools not installed here must be reported as not operational, never as covered
    assert ex["nmap"].status in ("unavailable", "ok", "failed")
    cov = json.loads(store.get_scan(sid).coverage_json)
    rows = {r["id"]: r for r in cov["rows"]}
    assert rows["headers"]["status"] == "tested" and rows["authz"]["status"] == "not_run"   # no test account was supplied
    assert rows["sast"]["status"] == "not_run"
    html = report.html_report(store, sid)
    assert "Assessment coverage and limitations" in html and "does not state that the site is secure" in html
    assert "hunter2" not in html and "AKIAABCDEFGHIJKLMNOP" not in html
    assert report.csv_report(store, sid).startswith("priority,severity")
    assert json.loads(report.json_report(store, sid))["findings"]
    # attack path chain: exposed .env/secret + ... only when both halves present
    assert isinstance(json.loads(store.get_scan(sid).summary_json)["attack_paths"], list)

def test_profile_cannot_exceed_authorisation(store, weak_url):
    tid = reg(store, weak_url, profile="passive")
    with pytest.raises(ScopeError):
        asyncio.run(run_scan(store, tid, profile="active_safe", enrich=False))

def test_target_must_be_in_scope(store):
    sc = Scope(include_hosts=["client.com"]); au = Authorisation("C", "Permission ref LAB-1", time.time() + 99, "passive")
    with pytest.raises(ScopeError): register_target(store, "https://other.com", sc, au)

def test_history_diff(store, weak_url):
    tid = reg(store, weak_url)
    s1 = asyncio.run(run_scan(store, tid, tools=[], enrich=False)); s2 = asyncio.run(run_scan(store, tid, tools=[], enrich=False))
    html = report.html_report(store, s2, previous_scan_id=s1)
    assert "Changes since previous scan" in html

def test_resume_skips_completed_work(store, weak_url):
    tid = reg(store, weak_url)
    sid = asyncio.run(run_scan(store, tid, tools=[], enrich=False))
    n = len(store.tool_execs(sid))
    with store.session() as s:
        from aegis.db import Scan
        s.get(Scan, sid).status = "interrupted"; s.commit()
    asyncio.run(resume_scan(store, sid))
    assert len(store.tool_execs(sid)) == n          # aegis-web not re-run
    assert store.get_scan(sid).status == "done" and store.findings(sid)

def test_audit_log_records_scope_decisions(store, weak_url):
    from aegis.db import AuditEvent
    tid = reg(store, weak_url); asyncio.run(run_scan(store, tid, tools=[], enrich=False))
    with store.session() as s:
        kinds = {a.kind for a in s.query(AuditEvent)}
    assert {"target_registered", "scan_started", "scope_allow", "scan_finished"} <= kinds


# ------------------------------------------------------------------ gau / waybackurls / katana adapters ---
def test_history_and_katana_adapters_parse():
    from aegis.adapters import ADAPTERS
    gau = ADAPTERS["gau"]()
    raw = "https://school.test/a\nhttps://school.test/backup.sql\nhttps://other.test/x\nnot a url\nhttps://school.test/a\n"
    f, assets = gau.parse(raw, "school.test", "")
    assert f == [] and [a["value"] for a in assets] == ["https://school.test/a", "https://school.test/backup.sql"]      # in-scope host only, de-duplicated
    assert gau.command("school.test", "", 5, "passive")[-1] == "school.test" and ADAPTERS["waybackurls"]().command("school.test", "", 5, "passive")[:2] == ["waybackurls", "-no-subs"]
    kat = ADAPTERS["katana"]()
    out = '{"request":{"method":"GET","endpoint":"https://school.test/api/x","tag":"js"}}\n{"request":{"endpoint":"https://evil.test/y"}}\nnot json\n'
    f, assets = kat.parse(out, "https://school.test/", "")
    assert [a["value"] for a in assets] == ["https://school.test/api/x"]
    cmd = " ".join(kat.command("https://school.test/", "", 5, "active_safe"))
    assert "-fs fqdn" in cmd and "-aff" not in cmd and "log ?out" in cmd         # exact host, no automatic form filling, logout-style links skipped
    assert kat.min_profile == "active_safe" and gau.min_profile == "passive"


def test_history_live_check_ignores_catch_all_pages():
    import asyncio, threading, time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from aegis.modules import history
    from aegis.scope import Authorisation, Scope, ScopeGuard

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            if self.path == "/backup.sql":
                body, ct = b"INSERT INTO users VALUES ('a','b');" * 20, "application/sql"
            else:                                     # single-page app: HTTP 200 for every other path
                body, ct = b"<html><title>SEMS</title>" + b"x" * 500 + b"</html>", "text/html"
            self.send_response(200); self.send_header("Content-Type", ct); self.end_headers(); self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    g = ScopeGuard(Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=500), Authorisation("T", "Lab authorisation TEST-009 history", time.time() + 3600, "active_safe"))
    urls = [f"{base}/backup.sql", f"{base}/admin/", f"{base}/old/", f"{base}/logo.png", f"{base}/", f"{base}/db.bak"]
    fs, detail = asyncio.run(history.verify(g, base, urls))
    srv.shutdown()
    titles = [f.title for f in fs]
    assert len(fs) == 1 and "backup.sql" in titles[0] and fs[0].severity == "high"      # /admin/, /old/, /db.bak look like the catch-all page: not reported
    assert "still answer" in detail
    assert history.pick([f"{base}/a.png", f"{base}/x.env", f"{base}/phpmyadmin/"], 10)[0][1] == "file"
