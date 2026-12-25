import asyncio
import hashlib
import hmac
import types

from aegis.models import Finding
from aegis.modules import access, tokens
from bench import provenance, scoring
from bench.api_manifest import MANIFEST

PAY = tokens.enc({"sub": "x"})


def test_forged_copies_are_what_they_claim():
    tok = tokens.hs({"typ": "JWT"}, PAY, b"secret")
    v = {r: t for r, _, t in tokens.variants(tok, [b"PUB"])}
    assert v["none-accepted"].endswith(".") and access.decode_jwt(v["null-signature"])[2] == ""
    h, p, s = v["key-confusion"].split(".")
    assert tokens.b64(hmac.new(b"PUB", f"{h}.{p}".encode(), hashlib.sha256).digest()) == s and "weak-secret-forged" in v
    h, p, s = v["jwk-injection"].split(".")
    k = access.decode_jwt(v["jwk-injection"])[0]["jwk"]
    n = int.from_bytes(access._b64(k["n"]), "big")
    assert pow(int.from_bytes(access._b64(s), "big"), 65537, n).to_bytes(256, "big").endswith(hashlib.sha256(f"{h}.{p}".encode()).digest())
    assert all(access.decode_jwt(t)[1] == {"sub": "x"} for t in v.values())        # never another person's claims


def _run(accept):
    async def get(url, client=None, **k):
        if client is None:
            return types.SimpleNamespace(status_code=404, text="", content=b"", headers={})
        tok = client.headers.get("Authorization", "")[7:]
        good = url.endswith("/me") and accept(tok)
        return types.SimpleNamespace(status_code=200 if good else 401, is_redirect=False, headers={"content-type": "application/json"}, content=b'{"me":1}', text='{"me":1}')
    aud = types.SimpleNamespace(g=types.SimpleNamespace(require_profile=lambda p: None), base="http://t", host="t", get=get, auth_cfg=types.SimpleNamespace(verify_url="", allow_invalid_tls=False))
    s = types.SimpleNamespace(token=GOOD, account=None)
    return asyncio.run(tokens.forge_tests(aud, "a", s, types.SimpleNamespace(api_urls={"http://t/me"})))


GOOD = tokens.hs({"typ": "JWT"}, PAY, b"a-long-random-key-nobody-guesses")


def test_server_that_checks_properly_is_quiet_and_careless_ones_are_not():
    assert _run(lambda t: t == GOOD) == ([], _run(lambda t: t == GOOD)[1])
    assert [f.rule_id for f in _run(lambda t: t == GOOD or (t.count(".") == 2 and t.endswith(".") and access.decode_jwt(t)[0]["alg"].lower() == "none"))[0]] == ["jwt:none-accepted:a"]
    assert [f.rule_id for f in _run(lambda t: t.startswith("eyJ"))[0]] == ["jwt:not-verified:a"]
    assert [(f.rule_id, f.verification) for f in _run(lambda t: True)[0]] == [("access:token-ignored:a", "needs_manual")]


def test_a_finding_that_needs_a_person_is_not_a_detection():
    f = lambda v: Finding(title="t", category="c", severity="high", asset="a", source="s", rule_id="x:1", verification=v)      # noqa: E731
    assert scoring.status("x:", [f("likely")]) == "found" and scoring.status("x:", [f("needs_manual")]) == "manual_required" and scoring.status("y:", [f("likely")]) == "missed"
    c = scoring.counts({"a": "found", "b": "manual_required", "c": "not_tested"})
    assert (c["total"], c["found"], c["manual"], c["not_tested"], c["false_alarms"]) == (3, 1, 1, 1, None)


def test_manifest_lists_all_119_and_explains_every_gap():
    assert len(MANIFEST) == 119
    assert all(v.get("reason") for v in MANIFEST.values() if v["status"] in ("unsupported", "manual")) and all(v.get("expect") for v in MANIFEST.values() if v["status"] == "wired")


def test_stamp_names_commit_run_target_and_checklist(monkeypatch):
    monkeypatch.setenv("GITHUB_RUN_ID", "77")
    monkeypatch.setenv("BENCH_TARGET_VERSION", "v9")
    d = provenance.Stamp("t", ["a"]).finish()
    assert d["run_id"] == "77" and d["target_version"] == "v9" and d["checklist_items"] == 1 and "run 77" in provenance.line(d)
    assert provenance.checklist_version(["a"]) != provenance.checklist_version(["b"])
