"""Public demo: visitors can only scan the built-in sample site, one scan at a time, and the page reports honestly."""
import socket
import time

import pytest
from fastapi.testclient import TestClient

from aegis import demo
from aegis.lab.app import SEED


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(demo, "desk", demo.Desk())
    return TestClient(demo.app)


def finish(client, mode, limit=120):
    t0 = time.time()
    while time.time() - t0 < limit:
        v = client.get(f"/scan/{mode}").json()
        if v["status"] in ("done", "failed"):
            return v
        time.sleep(0.3)
    raise AssertionError("demo scan did not finish")


def test_both_copies_scan_end_to_end(client):
    assert client.post("/scan/vulnerable").json()["status"] in ("queued", "running")
    client.post("/scan/secure")
    weak, fixed = finish(client, "vulnerable"), finish(client, "secure")
    assert weak["status"] == fixed["status"] == "done"
    weak_states = {k["id"]: k["state"] for k in weak["result"]["key"]}
    assert {k for k, s in weak_states.items() if s != "found"} == {"xss:runtime"} and weak_states["xss:runtime"] == "not_tested"
    assert {k["state"] for k in fixed["result"]["key"]} == {"clean", "not_tested"}
    assert {s["id"] for s in weak["steps"]} <= set(demo.CHECK_NAMES)              # every step has a plain name
    for kind in ("client", "technical"):
        r = client.get(f"/report/vulnerable/{kind}")
        assert r.status_code == 200 and "AEGIS Security Assessment" in r.text
        assert not any(u["password"] in r.text for u in SEED["users"])


def test_a_visitor_cannot_choose_a_target(client):
    for path in ("/scan/example.com", "/scan/http:%2F%2Fexample.com", "/report/other/client"):
        assert client.post(path).status_code in (404, 405)
        assert client.get(path).status_code == 404
    routes = {r.path for r in demo.app.routes}
    assert routes == {"/", "/demo.js", "/demo.css", "/healthz", "/scan/{mode}", "/report/{mode}/{kind}"}      # none of the dashboard API


def test_many_requests_share_one_scan(client, monkeypatch):
    started = []
    async def slow(run):
        started.append(run.mode)
        import asyncio
        await asyncio.sleep(0.5)
        run.result = {}
    monkeypatch.setattr(demo, "_scan", slow)
    for _ in range(20):
        client.post("/scan/vulnerable")
        client.post("/scan/secure")
    finish(client, "vulnerable"); finish(client, "secure")
    assert sorted(started) == ["secure", "vulnerable"]


def test_failure_is_shown_without_internal_details(client, monkeypatch):
    async def boom(run):
        raise RuntimeError("secret path /srv/x")
    monkeypatch.setattr(demo, "_scan", boom)
    client.post("/scan/secure")
    v = finish(client, "secure")
    assert v["status"] == "failed" and "secret" not in str(v)


def test_sample_site_listens_on_loopback_only():
    srv = demo.make_server("vulnerable")
    try:
        assert srv.server_address[0] == "127.0.0.1"
        with socket.socket() as s:
            s.settimeout(1)
            assert s.connect_ex((socket.gethostbyname(socket.gethostname()), srv.server_port)) != 0 or socket.gethostbyname(socket.gethostname()).startswith("127.")
    finally:
        srv.server_close()


def test_page_has_strict_headers(client):
    r = client.get("/")
    assert r.status_code == 200 and "script-src 'self'" in r.headers["content-security-policy"] and "unsafe-inline" not in r.headers["content-security-policy"]
