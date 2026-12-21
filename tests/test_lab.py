"""Measured detection: AEGIS against the sample lab. `vulnerable` must trigger every item of the answer key (LAB_FLAWS); `secure` (same app, flaws fixed) must trigger none."""
import asyncio
import json
import threading
import time

import pytest

from aegis.lab.app import LAB_FLAWS, SEED, make_server
from aegis.modules import jscrawl
from aegis.modules.auth import Account, AuthConfig
from aegis.modules.web import WebAuditor
from aegis.scope import Authorisation, Scope, ScopeGuard

PW = {u["username"]: u["password"] for u in SEED["users"]}

from aegis.lab.selftest import MANIFEST, scan_lab


def _have_browser():
    if not jscrawl.available()[0]:
        return False
    try:
        async def t():
            from playwright.async_api import async_playwright
            async with async_playwright() as pw:
                b = await jscrawl._launch(pw); await b.close()
        asyncio.run(t()); return True
    except Exception:
        return False


def scan(mode, write=True, js=True):
    return scan_lab(mode, js=js, write=write)


@pytest.fixture(scope="module")
def vuln():
    return scan("vulnerable")[0]


@pytest.fixture(scope="module")
def secure():
    return scan("secure")[0]


def rules(wa): return [f.rule_id for f in wa.findings]


@pytest.mark.skipif(not _have_browser(), reason="no headless browser available")
def test_vulnerable_lab_every_planted_flaw_is_found(vuln):
    r = rules(vuln)
    missing = [k for k in LAB_FLAWS if not any(x.startswith(k) for x in r)]
    assert not missing, f"planted flaws NOT detected: {missing}\n{sorted(set(x.split(':')[0] + ':' + x.split(':')[1] for x in r if ':' in x))}"


@pytest.mark.skipif(not _have_browser(), reason="no headless browser available")
def test_secure_lab_reports_none_of_the_planted_flaws(secure):
    r = rules(secure)
    false_pos = [x for x in r if any(x.startswith(k) for k in LAB_FLAWS)]
    assert not false_pos, f"FALSE POSITIVES on the fixed app: {false_pos}"


@pytest.mark.skipif(not _have_browser(), reason="no headless browser available")
def test_matrix_evidence_and_no_secrets_stored(vuln):
    m = next(a for a in vuln.assets if a["type"] == "access_matrix")["matrix"]
    assert "UNEXPECTED" in json.dumps(m["alice-doc"]) and "UNEXPECTED" not in json.dumps(m["alice-disposable"].get("alice", ""))
    blob = json.dumps([f.__dict__ for f in vuln.findings], default=str) + json.dumps(vuln.assets, default=str)
    for pw in PW.values():
        assert pw not in blob
    assert "SAMPLE: Maths" not in blob and "SAMPLE: Confidential" not in blob            # record contents are never stored


def test_without_write_approval_nothing_is_changed():
    wa, srv = scan("vulnerable", write=False, js=False)
    assert not any(x.startswith(("access:write-bola", "access:delete-bola", "access:mass-assignment", "access:csrf", "ssrf:callback", "auth:enumeration")) for x in rules(wa))
    assert any(x.startswith("access:bola-confirmed") for x in rules(wa))                 # read-only matrix still runs
    assert srv.state.docs[3]["title"].startswith("Parent contact") and srv.state.users[1]["role"] == "user"


def test_manifest_must_say_disposable():
    bad = dict(MANIFEST, disposable=False)
    srv = make_server("vulnerable")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    g = ScopeGuard(Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=500), Authorisation("Lab", "Sample lab authorisation LAB-001 for self test", time.time() + 3600, "advanced", advanced_approved=True))
    cfg = AuthConfig([Account(k, k, v) for k, v in PW.items()], base + "/api/login", "json", manifest=bad, write_approved=True)
    wa = asyncio.run(WebAuditor(g, base, "advanced", crawl={"enabled": True, "max_pages": 5, "max_depth": 1, "js": False}, auth_cfg=cfg).run())
    srv.shutdown()
    assert not any(x.startswith(("access:write-bola", "access:delete-bola")) for x in rules(wa))
    assert srv.state.docs.get(3) is not None


def test_lab_new_probe_flaws_found_and_not_on_fixed_app():
    from aegis.lab.selftest import scan_lab
    vuln, _ = scan_lab("vulnerable", js=False)
    sec, _ = scan_lab("secure", js=False)
    v = [f.rule_id for f in vuln.findings]
    s = [f.rule_id for f in sec.findings]
    for k in ("probe:traversal", "probe:cmdi", "ssrf:probe"):
        assert any(x.startswith(k) for x in v), k
        assert not any(x.startswith(k) for x in s), k


def test_scanner_never_follows_a_get_link_that_switches_a_setting():
    wa, srv = scan("vulnerable", write=False, js=False)
    assert not getattr(srv.state, "toggled", False)
