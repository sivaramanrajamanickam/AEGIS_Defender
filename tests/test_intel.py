import asyncio, datetime as dt
from aegis import intel
from aegis.models import Finding

def kev_entry(cve, vendor, product, days_ago):
    return {"cveID": cve, "vendorProject": vendor, "product": product, "vulnerabilityName": "Test vuln",
            "dateAdded": (dt.date.today() - dt.timedelta(days=days_ago)).isoformat(), "shortDescription": "d", "requiredAction": "Apply updates."}

KEV = [kev_entry("CVE-2099-0001", "Apache", "HTTP Server", 10), kev_entry("CVE-2099-0002", "Apache", "HTTP Server", 900),
       kev_entry("CVE-2099-0003", "Oracle", "WebLogic", 5)]       # format samples, not real CVEs

def test_stack_match_flags_only_recent_relevant_entries_as_manual():
    assets = [{"type": "http_service", "tech": ["server: Apache (Ubuntu)"], "server": "Apache"}]
    out = intel.kev_stack_findings(assets, [], KEV, "t.example")
    assert [f.cve[0] for f in out] == ["CVE-2099-0001"]               # old + unrelated excluded
    assert out[0].verification == "needs_manual" and out[0].kev and out[0].confidence == "low"

def test_visible_version_is_compared_and_distribution_packages_need_a_person():
    out = intel.kev_stack_findings([{"type": "http_service", "tech": [], "server": "Apache/2.4.49 (Unix)"}], [], KEV, "t.example")
    assert "CVE-2021-41773" in out[0].cve and out[0].verification == "likely" and "newer than 2.4.49" in out[0].remediation and "at least 2.4.60" in out[0].remediation
    out = intel.kev_stack_findings([{"type": "http_service", "tech": [], "server": "Apache/2.4.29 (Ubuntu)"}], [], KEV, "t.example")
    assert out and all(f.verification == "needs_manual" for f in out)

def test_no_tech_no_findings():
    assert intel.kev_stack_findings([], [], KEV, "t.example") == []

def test_kev_flag_applied_to_findings_and_failures_are_reported(monkeypatch):
    f = Finding(title="x", category="c", severity="high", asset="a", source="nuclei", cve=["CVE-2099-0001"])
    st = asyncio.run(intel.enrich([f], KEV))
    assert f.kev is True and st["kev"] == "ok"

def test_offline_falls_back_to_snapshot(tmp_path, monkeypatch):
    import json
    snap = tmp_path / "kev_snapshot.json"; snap.write_text(json.dumps({"dateReleased": "2026-01-01", "vulnerabilities": KEV}))
    monkeypatch.setattr(intel, "KEV_URL", "http://127.0.0.1:9/none"); monkeypatch.setattr(intel, "_snapshot_paths", lambda: [snap])
    kev, src = asyncio.run(intel.load_kev())
    assert len(kev) == 3 and "snapshot" in src and "failed" in src

def test_markdown_digest():
    assert "CVE-2099-0001" in intel.recent_kev_markdown(KEV) and "CVE-2099-0002" not in intel.recent_kev_markdown(KEV)
