import asyncio
import types

from aegis import identify, vulns


def _get(pages, default=None):
    async def get(url):
        body = next((b for p, b in pages.items() if url == "http://t" + p), default)
        return None if body is None else types.SimpleNamespace(status_code=200, headers={"server": pages.get("server", "x")}, text=body)
    return get


def test_products_are_named_with_their_version_and_reach_the_version_list():
    seen = asyncio.run(identify.look(_get({"/": '{"cluster_name":"e","version":{"number":"1.4.2"}}', "/login.jsp": "Openfire, Version: 4.7.4", "server": "MiniServ/1.910"}), "http://t"))
    assert set(seen) == {"Elasticsearch version 1.4.2", "Openfire version 4.7.4", "Webmin version 1.910"}
    assert {(s["friendly"], s["version"]) for s in vulns.web_stack(seen)} == {("Elasticsearch", "1.4.2"), ("Openfire", "4.7.4"), ("Webmin", "1.910")}


def test_a_site_that_answers_everything_is_not_mistaken_for_a_product():
    assert asyncio.run(identify.look(_get({}, default='{"message": "ok", "version": "9.9.9"}'), "http://t")) == []
