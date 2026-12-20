import time, pytest
from aegis.scope import Authorisation, Scope, ScopeGuard, ScopeError

def auth(**kw):
    d = dict(authorised_by="Client", statement="Written permission 2026-12-01", expires_at=time.time() + 100, profile="passive"); d.update(kw)
    return Authorisation(**d)

def test_requires_authorisation_statement():
    with pytest.raises(ScopeError): ScopeGuard(Scope(["a.com"]), auth(statement="ok"))

def test_expired_authorisation_rejected():
    with pytest.raises(ScopeError): ScopeGuard(Scope(["a.com"]), auth(expires_at=time.time() - 1))

def test_advanced_needs_approval():
    with pytest.raises(ScopeError): ScopeGuard(Scope(["a.com"]), auth(profile="advanced"))
    ScopeGuard(Scope(["a.com"]), auth(profile="advanced", advanced_approved=True))

def test_host_allow_and_deny():
    g = ScopeGuard(Scope(["example.com", "*.example.com"], exclude_hosts=["admin.example.com"]), auth())
    g.check_url("https://example.com/x"); g.check_url("https://shop.example.com/")
    for bad in ("https://evil.com/", "https://admin.example.com/", "https://example.com.evil.com/", "ftp://example.com/"):
        with pytest.raises(ScopeError): g.check_url(bad)

def test_excluded_paths():
    g = ScopeGuard(Scope(["example.com"], exclude_paths=["/admin/*"]), auth())
    with pytest.raises(ScopeError): g.check_url("https://example.com/admin/users")

def test_private_ips_blocked_by_default():
    g = ScopeGuard(Scope(["127.0.0.1"]), auth())
    with pytest.raises(ScopeError): g.check_url("http://127.0.0.1/")

def test_profile_gating():
    g = ScopeGuard(Scope(["a.com"]), auth(profile="passive"))
    with pytest.raises(ScopeError): g.require_profile("active_safe")

def test_expiry_during_run_blocks_requests():
    g = ScopeGuard(Scope(["a.com"]), auth(expires_at=time.time() + 0.2)); time.sleep(0.3)
    with pytest.raises(ScopeError): g.check_url("https://a.com/")
