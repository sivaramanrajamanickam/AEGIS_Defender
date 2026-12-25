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


def test_a_product_that_hides_its_version_becomes_a_task_for_a_person():
    from aegis import intel
    seen = asyncio.run(identify.look(_get({"/": "hello", "/users/sign_in": '<meta content="GitLab" property="og:site_name">'}), "http://t"))
    assert seen == ["GitLab" + identify.HIDDEN]
    fs = intel.kev_stack_findings([{"type": "http_service", "tech": seen}], [], [], "t")
    assert [f.rule_id for f in fs] == ["kev-unversioned:gitlab-gitlab"]
    assert "CVE-2021-22205" in fs[0].cve and fs[0].verification == "needs_manual" and "CVE-2021-22205" in fs[0].remediation


def test_every_product_name_exists_in_the_cisa_list():
    from aegis import kev
    names = {(r[1], r[2]) for e in kev.pack()["cves"].values() for r in e["rules"]}
    assert [r for r in identify.PATTERNS + identify.SERVICES if (r[1], r[2]) not in names] == []
    assert [r for r in identify.NAMED if (r[2], r[3]) not in names] == []


def test_service_greetings_are_compared_too():
    from aegis import intel
    fs = intel.kev_stack_findings([{"type": "port", "value": "t:61616/tcp", "service": "apachemq", "version": "ActiveMQ OpenWire transport 5.17.3"}], [], [], "t")
    assert any("CVE-2023-46604" in f.cve for f in fs)


def test_erlang_ssh_greeting():
    assert [f.cve for f in identify.erlang_ssh(["ssh SSH-2.0-Erlang/5.1.4.7"], "t")] == [["CVE-2025-32433"]]
    assert not identify.erlang_ssh(["SSH-2.0-Erlang/5.2.10"], "t") and not identify.erlang_ssh(["SSH-2.0-OpenSSH_9.6"], "t")


def test_nmap_check_for_a_listed_flaw():
    from aegis.adapters.tools import Nmap
    xml = '<nmaprun><host><address addr="10.0.0.5"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="ssl"/><script id="ssl-heartbleed" output="&#xa;  VULNERABLE:&#xa;    State: %s&#xa;    CVE-2014-0160"/></port></ports></host></nmaprun>'
    f, _ = Nmap().parse("", "10.0.0.5", xml % "VULNERABLE")
    assert [x.cve for x in f] == [["CVE-2014-0160"]]
    assert Nmap().parse("", "10.0.0.5", xml % "NOT VULNERABLE")[0] == []
