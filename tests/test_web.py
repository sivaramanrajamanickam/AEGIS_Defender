import asyncio
from aegis.modules.web import WebAuditor
from tests.conftest import make_guard

def run(url, profile="active_safe", **kw):
    wa = asyncio.run(WebAuditor(make_guard(profile=profile, **kw), url, profile).run())
    return wa

def rules(wa): return {f.rule_id for f in wa.findings}

def test_weak_site_findings(weak_url):
    wa = run(weak_url); r = rules(wa)
    for expected in ["hdr:content-security-policy:missing", "hdr:x-content-type-options:missing", "hdr:clickjacking:missing",
                     "disc:server", "disc:x-powered-by", "disc:generator", "exposed:/.env", "exposed:/.git/config", "exposed:/phpinfo.php",
                     "dirlist:/uploads/", "cors:reflect-creds", "js:sourcemap", "methods:risky", "tls:no-https"]:
        assert expected in r, f"missing {expected}; got {sorted(r)}"
    assert any(x.startswith("cookie:PHPSESSID") for x in r)
    assert any(x.startswith("lib:jQuery") for x in r)
    assert any(x.startswith("secret:AWS") for x in r)
    assert any(x.startswith("html:no-sri") for x in r)
    # HSTS is not expected over plain http
    assert "hdr:strict-transport-security:missing" not in r

def test_secret_is_redacted(weak_url):
    wa = run(weak_url)
    s = next(f for f in wa.findings if f.rule_id.startswith("secret:AWS"))
    assert "AKIAABCDEFGHIJKLMNOP" not in s.evidence and "redacted" in s.evidence
    env = next(f for f in wa.findings if f.rule_id == "exposed:/.env")
    assert "hunter2" not in env.evidence

def test_confirmed_vs_manual(weak_url):
    wa = run(weak_url)
    assert next(f for f in wa.findings if f.rule_id == "exposed:/.env").verification == "confirmed"
    assert next(f for f in wa.findings if f.rule_id == "html:no-csrf-token").verification == "needs_manual"

def test_hardened_site_has_no_header_or_cookie_findings(hard_url):
    wa = run(hard_url); r = rules(wa)
    assert not [x for x in r if x.startswith(("hdr:", "cookie:", "exposed:/.", "dirlist", "cors:"))], r

def test_soft404_does_not_create_exposed_file_false_positives(soft_url):
    wa = run(soft_url)
    assert not [f for f in wa.findings if f.category == "exposed-files" and f.severity != "info"]

def test_passive_profile_skips_active_checks(weak_url):
    wa = run(weak_url, profile="passive")
    st = {c.id: c.status for c in wa.checks}
    assert st["exposed-files"] == "skipped" and st["cors"] == "skipped" and st["headers"] == "executed"
    assert "exposed:/.env" not in rules(wa)

def test_out_of_scope_requests_never_made(weak_url):
    # scope only allows 'localhost' while URL uses 127.0.0.1 -> everything must be refused, nothing probed
    g = make_guard(host="localhost")
    wa = asyncio.run(WebAuditor(g, weak_url, "active_safe").run())
    assert wa.findings == [] and wa.checks[0].id == "scope" and wa.checks[0].status == "error"
