from aegis import correlation as C, risk
from aegis.models import Finding

def F(**k):
    d = dict(title="t", category="c", severity="low", asset="a.com", source="x"); d.update(k); return Finding(**d)

def test_cross_tool_dedupe_merges_same_weakness():
    a = F(title="Missing HSTS header", rule_id="hdr:strict-transport-security:missing", source="aegis-web", verification="confirmed")
    b = F(title="Strict-Transport-Security Header Not Set", severity="medium", source="zap", url="https://a.com/x")
    out = C.deduplicate([a, b])
    assert len(out) == 1 and sorted(out[0].sources) == ["aegis-web", "zap"] and out[0].severity == "medium" and out[0].verification == "confirmed"
    assert out[0].root_cause == "Missing / weak browser security headers"

def test_never_merge_unrelated_same_category():
    a = F(title="A", rule_id="exposed:/.env", url="https://a.com/.env")
    b = F(title="B", rule_id="exposed:/.git/config", url="https://a.com/.git/config")
    assert len(C.deduplicate([a, b])) == 2

def test_same_cve_different_asset_not_merged():
    assert len(C.deduplicate([F(cve=["CVE-1-1"], title="x"), F(cve=["CVE-1-1"], title="y", asset="b.com")])) == 2

def test_suppression_keeps_finding_but_marks_fp():
    out = C.apply_suppressions([F(rule_id="zap:10038", url="https://a.com/")], [{"rule_id": "zap:*", "reason": "accepted"}])
    assert out[0].verification == "false_positive"

def test_attack_path_requires_both_halves():
    fs = [F(rule_id="exposed:/.env", url="u")]
    assert not C.attack_paths(fs)
    fs.append(F(rule_id="nmap:exposed-3306", url="u2"))
    assert C.attack_paths(fs)[0]["severity"] == "critical"

def test_diff():
    o = [dict(id="1", verification="confirmed", severity="low"), dict(id="2", verification="confirmed", severity="low")]
    n = [dict(id="2", verification="confirmed", severity="low"), dict(id="3", verification="confirmed", severity="high")]
    d = C.diff_scans(o, n)
    assert [x["id"] for x in d["new"]] == ["3"] and [x["id"] for x in d["fixed"]] == ["1"] and len(d["regressions"]) == 1

def test_priority_ordering():
    assert risk.priority(F(severity="high", verification="confirmed", confidence="high")) > risk.priority(F(severity="high", verification="needs_manual", confidence="low"))
    assert risk.priority(F(severity="low", kev=True)) > risk.priority(F(severity="low"))
    assert risk.priority(F(severity="critical", verification="false_positive")) == 0
