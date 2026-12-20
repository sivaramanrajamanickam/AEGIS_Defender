import asyncio, json
_sleep = asyncio.sleep
import httpx
from aegis import vulns, remediation
from aegis.host import runner

NVD_RESP = {"vulnerabilities": [
    {"cve": {"id": "CVE-2024-0001", "descriptions": [{"lang": "en", "value": "Heap overflow in thing"}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}, "cisaExploitAdd": "2024-02-01",
              "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding": "121.0"}]}]}]}},
    {"cve": {"id": "CVE-2023-0002", "descriptions": [{"lang": "en", "value": "Info leak"}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.3}}]},
              "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"}]}]}]}}]}   # any-version entry: must be skipped


def test_windows_software_matching_and_cpe():
    items, un = vulns.match_windows_software([
        {"name": "Google Chrome", "version": "120.0.6099.109"}, {"name": "7-Zip 23.01 (x64)", "version": "23.01"}, {"name": "Notepad++ (64-bit x64)", "version": "8.6.2"},
        {"name": "Git", "version": "2.43.0.windows.1"}, {"name": "Python 3.12.1 (64-bit)", "version": "3.12.1150.0"}, {"name": "Some Random Tool", "version": "1.0"}])
    cp = {i["friendly"]: i["cpe"] for i in items}
    assert cp["Google Chrome"] == "cpe:2.3:a:google:chrome:120.0.6099.109:*:*:*:*:*:*:*"
    assert cp["Git"].startswith("cpe:2.3:a:git-scm:git:2.43.0:") and "notepad\\+\\+" in cp["Notepad++"] and un == 1
    assert len(items) == 5


def test_web_stack_extraction():
    items = vulns.web_stack(["Apache/2.4.29 (Ubuntu)", "PHP/7.2.1", "WordPress 5.1.1", "nginx", "Apache/2.4.29 again"])
    assert [i["friendly"] for i in items] == ["Apache HTTP Server", "PHP", "WordPress"]


def test_nvd_parse_and_finding(monkeypatch):
    def handler(req):
        assert "cpeName=cpe%3A2.3%3Aa%3Agoogle%3Achrome" in str(req.url) or "cpeName=cpe:2.3:a:google:chrome" in str(req.url)
        return httpx.Response(200, json=NVD_RESP)
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            monkeypatch.setattr(vulns.asyncio, "sleep", lambda *_: _sleep(0))
            items = [{"name": "Google Chrome 120", "friendly": "Google Chrome", "version": "120.0", "cpe": vulns.cpe_for("google", "chrome", "120.0")}]
            return await vulns.nvd_findings(items, "pc", "host://pc", client=c)
    fs, st = asyncio.run(go())
    assert len(fs) == 1 and fs[0].kev and fs[0].severity == "critical" and "EXPLOITED" in fs[0].evidence and fs[0].cve[0] == "CVE-2024-0001"
    assert fs[0].verification == "likely"                              # name->CPE mapping is heuristic: never 'confirmed'
    assert remediation.guide_for(fs[0].to_dict())["steps"][0].startswith("Open the CVE list")
    assert fs[0].cve == ["CVE-2024-0001"] and "any version" in fs[0].evidence       # the unscoped CVE-2023-0002 is counted, not listed


def test_osv_unfixed_advisories_not_listed():
    def handler(req):
        if req.url.path.endswith("querybatch"):
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "USN-9"}]}]})
        return httpx.Response(200, json={"id": "USN-9", "aliases": ["CVE-2024-1"], "summary": "no fix yet", "affected": [{"ranges": [{"events": [{"introduced": "0"}]}]}]})
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await vulns.osv_findings([{"name": "x", "version": "1", "source": "x", "source_version": "1"}], {"id": "debian", "version_id": "12"}, "s", "host://s", client=c)
    fs, st = asyncio.run(go())
    assert fs == [] and st["unfixed_advisories_sampled"] == 1


def test_nvd_failure_is_reported_not_silent(monkeypatch):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(500))) as c:
            monkeypatch.setattr(vulns.asyncio, "sleep", lambda *_: _sleep(0))
            items = [{"name": "x", "friendly": "X", "version": "1", "cpe": vulns.cpe_for("a", "b", "1")}]
            return await vulns.nvd_findings(items, "pc", "u", client=c)
    fs, st = asyncio.run(go())
    assert fs == [] and st["failed"] == 1 and st["errors"]


def test_osv_ecosystem_and_findings():
    assert vulns.osv_ecosystem({"id": "ubuntu", "version_id": "22.04"}) == "Ubuntu:22.04:LTS"
    assert vulns.osv_ecosystem({"id": "ubuntu", "version_id": "23.10"}) == "Ubuntu:23.10"
    assert vulns.osv_ecosystem({"id": "debian", "version_id": "12"}) == "Debian:12"
    assert vulns.osv_ecosystem({"id": "rhel", "version_id": "9"}) is None
    def handler(req):
        if req.url.path.endswith("querybatch"):
            body = json.loads(req.content)
            assert body["queries"][0]["package"] == {"name": "openssl", "ecosystem": "Ubuntu:22.04:LTS"}
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "USN-1-1"}]}, {}]})
        return httpx.Response(200, json={"id": "USN-1-1", "aliases": ["CVE-2024-9999"], "summary": "openssl bug", "database_specific": {"severity": "high"}, "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.0.2-0ubuntu1.12"}]}]}]})
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            pk = [{"name": "libssl3", "version": "3.0.2-0ubuntu1.10", "source": "openssl", "source_version": "3.0.2-0ubuntu1.10"}, {"name": "bash", "version": "5.1", "source": "bash", "source_version": "5.1"}]
            return await vulns.osv_findings(pk, {"id": "ubuntu", "version_id": "22.04"}, "srv", "host://srv", client=c)
    fs, st = asyncio.run(go())
    assert len(fs) == 1 and fs[0].cve == ["CVE-2024-9999"] and fs[0].severity == "high" and fs[0].verification == "confirmed"


def test_host_vulns_offline_failure_is_visible(monkeypatch):
    async def boom(*a, **k): raise httpx.ConnectError("no network")
    monkeypatch.setattr(vulns, "nvd_findings", boom)
    fs, tool = asyncio.run(vulns.host_vulns({"meta": {"collector": "aegis-windows", "hostname": "pc"}, "software": [{"name": "7-Zip 23.01", "version": "23.01"}]}))
    assert fs == [] and tool["status"] == "failed" and "NOT checked" in tool["detail"]


def test_unsupported_distro_is_not_assessed_not_clean():
    fs, tool = asyncio.run(vulns.host_vulns({"meta": {"collector": "aegis-linux", "hostname": "x"}, "os": {"id": "rhel", "version_id": "9"}, "packages": [{"name": "a", "version": "1"}]}))
    assert tool["status"] == "skipped" and "not supported" in tool["detail"]
