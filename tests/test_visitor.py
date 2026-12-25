"""Visitor view: the weak sample shop must trigger every planted item, the clean one nothing, and outside addresses alone are never a warning."""
import asyncio
import copy
import io
import tarfile

import pytest

from aegis import lint, visitor
from aegis.lab import visitor_site as S
from aegis.modules import jscrawl
from aegis.phishing import imitates


def _browser():
    async def t():
        async with jscrawl.async_playwright() as pw:
            await (await jscrawl._launch(pw)).close()
    try:
        asyncio.run(t())
        return True
    except Exception:
        return False


needs_browser = pytest.mark.skipif(not _browser(), reason="no browser installed")


@needs_browser
def test_weak_shop_every_item_and_clean_shop_nothing():
    async def both():
        return await asyncio.gather(S.look("weak"), S.look("clean"))
    weak, clean = asyncio.run(both())
    got = [f.rule_id for f in weak["findings"]]
    assert [k for k in S.VISITOR_FLAWS if not any(g.startswith(k) for g in got)] == []
    assert [f.rule_id for f in clean["findings"]] == []
    assert {p["host"] for p in clean["parties"]} == {"cdn.test", "counter.test", "helper.test"}          # listed, not accused
    assert "not proof" in clean["verdict"]


def test_changed_script_new_party_and_name_servers():
    vis = visitor.Visitor("https://shop.example/")
    old = {"scripts": {"https://cdn.example.net/lib@1.2.3/lib.js": "a" * 64, "https://ads.example.org/a.js": "a" * 64, "https://shop.example/app.js": "a" * 64}, "outside": ["cdn.example.net"], "dns": {"NS": ["ns1.example"], "A": ["192.0.2.1"]}}
    new = copy.deepcopy(old)
    assert visitor.compare(old, new, vis) == []
    new["scripts"] = {k: "b" * 64 for k in old["scripts"]}
    new["outside"], new["dns"]["NS"], new["dns"]["A"] = ["cdn.example.net", "new.example.org"], ["ns1.elsewhere"], ["192.0.2.2"]
    got = {f.rule_id: f for f in visitor.compare(old, new, vis)}
    assert got["visitor:script-changed:https://cdn.example.net/lib@1.2.3/lib.js"].severity == "high"
    assert got["visitor:script-changed:https://ads.example.org/a.js"].severity == "low"
    assert not any("app.js" in k for k in got)                                                          # the site's own script may change
    assert "visitor:new-parties" in got and "visitor:dns-changed:NS" in got
    assert all(f.verification == "needs_manual" for f in got.values())


def test_reputation_only_when_the_guarded_service_refuses():
    def ask(n, server, kind="A"):
        return {"bad.example": ["0.0.0.0"] if server == "1.1.1.2" else ["192.0.2.1"], "good.example": ["192.0.2.2"], "gone.example": [], "silent.example": None}[n]
    bad, note = visitor.reputation(["bad.example", "good.example", "gone.example", "silent.example"], ask)
    assert set(bad) == {"bad.example"} and note.startswith("1 name")


def test_library_compared_with_its_original():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        i = tarfile.TarInfo("package/dist/x.js")
        i.size = 4
        t.addfile(i, io.BytesIO(b"good"))

    async def fetch(u):
        assert u == "https://registry.npmjs.org/x/-/x-1.0.0.tgz"
        return buf.getvalue()
    u = "https://cdn.jsdelivr.net/npm/x@1.0.0/dist/x.js"
    assert asyncio.run(visitor.altered({u: b"good"}, fetch)) == []
    assert asyncio.run(visitor.altered({u: b"evil"}, fetch)) == [(u, "x 1.0.0")]
    assert asyncio.run(visitor.altered({u.replace("x.js", "y.js"): b"evil"}, fetch)) == []               # nothing to compare with: no claim


def test_well_known_helper_names_are_not_imitations():
    for h in ("www.google-analytics.com", "connect.facebook.net", "www.youtube-nocookie.com", "images-na.ssl-images-amazon.com", "appleid.cdn-apple.com", "cdn.jsdelivr.net", "code.jquery.com"):
        assert imitates(h) == "", h
    assert imitates("paypa1-cdn.example") and imitates("g00gle-analytics.example")


def test_document_reader():
    bad = "server {\n location /files {\n alias /srv/public/;\n }\n resolver 8.8.8.8;\n proxy_set_header Host $http_host;\n}"
    good = "server {\n location /files/ {\n alias /srv/public/;\n }\n resolver 10.0.0.2;\n proxy_set_header Host app.example;\n}"
    assert {r for r, *_ in lint.text(bad)[1]} == {"alias-slash", "public-dns", "host-passed-on"}
    assert lint.text(good)[1] == []
    assert lint.text("hello")[0] == ""
