import asyncio, os, time
os.environ.setdefault("AEGIS_TOKEN", "test-token")
from aegis import remediation, report
from aegis.modules.web import WebAuditor
from aegis.pipeline import register_target, run_scan
from aegis.scope import Authorisation, Scope
from tests.conftest import make_guard

def test_every_builtin_finding_has_a_specific_fix_guide(weak_url):
    wa = asyncio.run(WebAuditor(make_guard(), weak_url, "active_safe").run())
    generic = []
    for f in wa.findings:
        g = remediation.guide_for(f.to_dict())
        assert g["what"] and g["why"] and g["steps"], f.rule_id
        if f.severity != "info" and not g["snippets"] and not g["verify"]:
            generic.append(f.rule_id)
    assert not generic, f"fell back to generic guide: {generic}"

def test_header_bundle_has_all_stacks():
    b = remediation.bundle_for("Missing / weak browser security headers", [])
    assert {"nginx", "apache", "iis", "node"} <= set(b["snippets"]) and "Report-Only" in b["note"]

def _scan(store, url):
    sc = Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=500)
    au = Authorisation("Client", "Permission ref LAB-9 2026-12-20", time.time() + 3600, "active_safe")
    tid = register_target(store, url, sc, au)
    return tid, asyncio.run(run_scan(store, tid, tools=[], enrich=False))

def test_status_tracking_persists_across_rescans_and_shows_in_report(store, weak_url):
    tid, sid = _scan(store, weak_url)
    f = next(x for x in store.findings(sid) if x["rule_id"] == "exposed:/.env")
    store.set_remediation(tid, f["id"], "fixed", "removed file")
    sid2 = asyncio.run(run_scan(store, tid, tools=[], enrich=False))
    ctx = report.build_context(store, sid2)
    g = next(x for x in ctx["findings"] if x["id"] == f["id"])
    assert g["fix_status"] == "fixed" and g["fix_note"] == "removed file" and ctx["fixed"] >= 1

def test_client_report_has_fix_steps_but_no_evidence_or_tool_logs(store, weak_url):
    tid, sid = _scan(store, weak_url)
    html = report.html_report(store, sid, client=True)
    assert "How to fix" in html and "Copy" not in html and "Evidence" not in html
    assert "Tool execution status" not in html and "Asset inventory" not in html
    full = report.html_report(store, sid)
    assert "Evidence" in full and "Tool execution status" in full

def test_api_remediation_endpoint():
    os.environ["AEGIS_DB"] = "sqlite:///:memory:"
    from fastapi.testclient import TestClient
    from aegis.api import app
    c = TestClient(app); h = {"Authorization": "Bearer " + os.environ["AEGIS_TOKEN"]}
    assert c.put("/api/scans/nope/remediation/x", headers=h, json={"status": "fixed"}).status_code == 404
