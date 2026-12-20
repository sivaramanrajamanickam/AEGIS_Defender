import os
os.environ["AEGIS_TOKEN"] = "test-token"
os.environ["AEGIS_DB"] = "sqlite:///:memory:"
from fastapi.testclient import TestClient

def test_api_requires_token_and_sets_security_headers():
    from aegis.api import app
    c = TestClient(app)
    assert c.get("/api/tools").status_code == 401
    assert c.get("/api/scans", headers={"Authorization": "Bearer wrong"}).status_code == 401
    r = c.get("/api/scans", headers={"Authorization": "Bearer test-token"})
    assert r.status_code == 200 and r.json() == []
    h = c.get("/").headers
    assert h["x-frame-options"] == "DENY" and "default-src 'self'" in h["content-security-policy"]

def test_api_refuses_unauthorised_scan():
    from aegis.api import app
    c = TestClient(app)
    r = c.post("/api/scans", headers={"Authorization": "Bearer test-token"},
               json={"url": "https://example.com", "authorised_by": "", "statement": "x"})
    assert r.status_code == 400
