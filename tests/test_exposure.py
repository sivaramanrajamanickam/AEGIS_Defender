"""Open port -> known flaw -> public attack code, optional tools, and the leak search. No internet: outside services are played by a mock."""
import asyncio
import json
import shutil

import httpx
import pytest

from aegis import exploits, leaks, risk, vulns
from aegis.adapters import ADAPTERS
from aegis.adapters.tools import Gobuster, Nmap, Sqlmap, XSStrike
from aegis.models import Finding

NMAP = """<nmaprun><host><address addr="203.0.113.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="2.3.4"><cpe>cpe:/a:vsftpd:vsftpd:2.3.4</cpe></service></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="7.2p2 Ubuntu 4ubuntu2.8" extrainfo="Ubuntu Linux; protocol 2.0"><cpe>cpe:/a:openbsd:openssh:7.2p2</cpe></service></port>
<port protocol="tcp" portid="2222"><state state="open"/><service name="ssh" product="OpenSSH" version="7.2p2 Ubuntu 4ubuntu2.8"><cpe>cpe:/a:openbsd:openssh:7.2p2</cpe></service></port>
<port protocol="tcp" portid="999"><state state="open"/><service name="garcon"/></port></ports></host></nmaprun>"""


def _ports():
    return vulns.port_stack(Nmap().parse("", "x.example", NMAP)[1])


def test_every_open_port_gets_a_program_version_or_is_named_as_unknown():
    items, hidden = _ports()
    assert [(i["cpe"].split(":")[3:6], i["ports"]) for i in items] == [(["vsftpd_project", "vsftpd", "2.3.4"], ["203.0.113.5:21"]), (["openbsd", "openssh", "7.2"], ["203.0.113.5:22", "203.0.113.5:2222"])]
    assert hidden == ["203.0.113.5:999 (garcon)"]


def test_nvd_answer_is_tied_to_the_port_and_distribution_is_doubtful():
    def nvd(req):
        _, _, _, vendor, product, version = req.url.params["cpeName"].split(":")[:6]
        return httpx.Response(200, json={"vulnerabilities": [{"cve": {"id": "CVE-2016-6210", "descriptions": [{"lang": "en", "value": "x"}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.9}}]},
                              "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"}]}]}]}}]})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(nvd)) as c:
            return await vulns.nvd_findings(_ports()[0], "x.example", "https://x.example", client=c)
    old, vulns.asyncio.sleep = vulns.asyncio.sleep, lambda *_: old(0)
    try:
        fs, _ = asyncio.run(go())
    finally:
        vulns.asyncio.sleep = old
    ftp, ssh = fs
    assert ftp.url == "203.0.113.5:21" and "Open port 203.0.113.5:21" in ftp.evidence and ftp.verification == "likely"
    assert ssh.verification == "needs_manual" and "distribution" in ssh.evidence


@pytest.mark.parametrize("name,version,hit,miss", [("vsftpd", "2.3.4", "CVE-2011-2523", None), ("vsftpd", "3.0.5", None, "CVE-2011-2523"), ("OpenSSH", "7.2p2", "CVE-2018-15473", None), ("OpenSSH", "9.9", None, "CVE-2018-15473"),
                                                   ("Samba", "3.0.20", "CVE-2007-2447", None), ("Apache", "2.4.49", "CVE-2021-41773", None), ("Apache", "2.4.62", None, "CVE-2021-41773")])
def test_title_search_respects_versions(name, version, hit, miss):
    got = {x["cve"] for x in exploits.for_version(name, version)}
    assert (hit is None or hit in got) and (miss is None or miss not in got)


def test_exploit_lookup_explains_and_raises_priority_but_holds_no_code():
    x = exploits.lookup("cve-2017-0144")
    assert x["msf"] and x["edb"][0]["url"].startswith("https://www.exploit-db.com/exploits/") and x["gain"] == "own commands"
    assert exploits.lookup("CVE-1999-99999") is None and exploits.search("openssh 7.2") and not exploits.search("   ")
    a, b = (Finding(title="t", category="c", severity="high", asset="a", source="s", cve=[c]) for c in ("CVE-2017-0144", "CVE-1999-99999"))
    st = exploits.enrich([a, b])
    exploits.enrich([a])                                             # a second time adds nothing
    assert st["with_public_code"] == 1 and a.evidence.count("Public attack code") == 1 and "Public" not in b.evidence and risk.priority(a) == risk.priority(b) + 5
    assert "AEGIS did not run it" in a.evidence


def test_optional_tools_are_marked_and_careful():
    for c in (Gobuster, Sqlmap, XSStrike):
        assert ADAPTERS[c.id].opt_in
    assert Sqlmap.test_copy_only and XSStrike.test_copy_only and not Gobuster.test_copy_only
    s = Sqlmap()
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        cmd = " ".join(s.command("http://x", d + "/results.csv", 5, "advanced"))
    assert "--risk 1" in cmd and "--technique BEU" in cmd and not any(w in cmd for w in ("--dump", "--os-", "--file-", "--sql-", "--tables", "--dbs"))
    words = Gobuster.WORDS.read_text().split()
    from aegis.modules import careful
    assert 200 < len(words) < 400 and not any(careful.changes_data("/" + w) for w in words)


def test_tool_answers_are_read():
    _, a = Gobuster().parse("/admin                (Status: 301) [Size: 0] [--> http://t/admin/]\nbackup.sql           (Status: 200) [Size: 56]\nnoise\n", "http://t", "")
    assert [(x["value"], x["status"]) for x in a] == [("http://t/admin", 301), ("http://t/backup.sql", 200)]
    f, _ = Sqlmap().parse("", "http://t", "Target URL,Place,Parameter,Technique(s),Note(s)\nhttp://t/book?id=1,GET,id,BEU,\nhttp://t/ok?a=1,,,,\n")
    assert [x.verification for x in f] == ["confirmed"] and "yes/no" in f[0].evidence
    x = XSStrike(); x.now = "http://t/find?q=1"
    f, _ = x.parse("\x1b[93m[!]\x1b[0m Testing parameter: q\n[+] Payload: <a/onx=1>\n[!] Efficiency: 100\n[!] Confidence: 10\n[!] Testing parameter: z\n[+] Payload: y\n[!] Efficiency: 60\n", "http://t", "")
    assert [y.title for y in f] == ["Script text comes back unchanged in 'q' (XSStrike)"]


def _public(req):
    if req.url.host == "crt.sh":
        return httpx.Response(200, json=[{"name_value": "www.school.my\n*.school.my"}, {"name_value": "test.school.my\nshop.school.my"}, {"name_value": "evil-school.my"}])
    if req.url.host == "internetdb.shodan.io":
        return httpx.Response(200, json={"ports": [80, 443, 3306], "vulns": ["CVE-2017-0144"], "tags": [], "hostnames": ["www.school.my"]})
    return httpx.Response(200, json=[["original"], ["https://www.school.my/list/Ahmad bin Ali.xlsx"], ["https://www.school.my/old/backup.sql"], ["https://other.my/x.pdf"]])


def _look(host, handler=_public):
    asked = []

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: asked.append(r.url.host) or handler(r))) as c:
            async def resolve(_):
                return "8.8.8.8"
            return await leaks.look(host, client=c, resolve=resolve)
    return (*asyncio.run(go()), asked)


def test_leak_search_finds_names_ports_and_old_files_without_touching_the_site():
    fs, assets, log, asked = _look("www.school.my")
    assert set(asked) == {"crt.sh", "internetdb.shodan.io", "web.archive.org"} and all(x["status"] == "ok" for x in log)
    by = {f.rule_id: f for f in fs}
    assert "test.school.my" in by["leak:telling-names"].evidence and "evil-school.my" not in json.dumps(assets)
    assert "3306" in by["leak:shodan-ports"].evidence and by["leak:shodan-cves"].verification == "needs_manual"
    assert "MANUAL_REQUIRED" in by["leak:by-hand"].evidence
    d = leaks.documents([a["value"] for a in assets if a["type"] == "historic_url"], "www.school.my")
    assert "2 documents" in d.title and "Ahmad" not in json.dumps(d.to_dict())                                   # a pupil's name in a file name is never printed


def test_second_reader_of_certificate_logs(monkeypatch):
    async def nap(_):
        return None
    monkeypatch.setattr(leaks.asyncio, "sleep", nap)

    def down(r):
        if r.url.host == "crt.sh":
            return httpx.Response(502)
        return httpx.Response(200, json=[{"dns_names": ["old.school.my", "x.other.my"]}]) if r.url.host == "api.certspotter.com" else _public(r)
    fs, assets, log, _ = _look("www.school.my", down)
    assert log[0]["status"] == "ok" and "Cert Spotter" in log[0]["detail"] and [a["value"] for a in assets if a["type"] == "subdomain"] == ["old.school.my"]


def test_leak_search_says_what_it_could_not_ask(monkeypatch):
    async def nap(_):
        return None
    monkeypatch.setattr(leaks.asyncio, "sleep", nap)
    _, _, log, _ = _look("www.school.my", lambda r: httpx.Response(503))
    assert [x["status"] for x in log] == ["failed"] * 3 and all("NOT CHECKED" in x["detail"] for x in log)
    for h in ("127.0.0.1", "localhost", "10.0.0.4", "nas.local"):
        fs, _, log, asked = _look(h)
        assert not fs and not asked and {x["status"] for x in log} == {"skipped"}


def test_shared_address_is_not_blamed_on_the_site():
    def cdn(r):
        return httpx.Response(200, json={"ports": [80, 443, 8443], "vulns": [], "tags": ["cdn"], "hostnames": []}) if r.url.host == "internetdb.shodan.io" else httpx.Response(200, json=[])
    fs, *_ = _look("www.school.my", cdn)
    assert not [f for f in fs if f.rule_id.startswith("leak:shodan")]


def test_pipeline_links_ports_and_asks_before_optional_tools(tmp_path, monkeypatch):
    """Whole scan of a small local site: Gobuster (played by a small script) is only started when it is named, and its hits are asked again."""
    import http.server
    import stat
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): ...

        def do_GET(self):
            ok = self.path in ("/", "/backup.sql")
            b = b"INSERT INTO t VALUES (1);" * 9 if self.path == "/backup.sql" else b"<h1>hello</h1>"
            self.send_response(200 if ok else 404); self.send_header("Content-Type", "application/sql" if self.path == "/backup.sql" else "text/html"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    fake = tmp_path / "gobuster"
    fake.write_text("#!/bin/sh\necho 'backup.sql           (Status: 200) [Size: 225]'\necho 'robots.txt           (Status: 200) [Size: 9]'\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}:{__import__('os').environ['PATH']}")
    from aegis.db import Store
    from aegis.pipeline import register_target, run_scan
    from aegis.scope import Authorisation, Scope
    import time
    store = Store(f"sqlite:///{tmp_path}/a.db")
    now = time.time()
    url = f"http://127.0.0.1:{srv.server_port}"
    tid = register_target(store, url, Scope(include_hosts=["127.0.0.1"], allow_private_ips=True, max_rps=200), Authorisation("t", "own test server on this computer", now + 3600, "active_safe"))
    got = {}
    for named in ([], ["gobuster", "sqlmap"]):
        sid = asyncio.run(run_scan(store, tid, profile="active_safe", tools=[], with_tools=named, enrich=False, crawl={"enabled": False}))
        got[bool(named)] = ({t.tool: t for t in store.tool_execs(sid)}, store.findings(sid))
    assert "gobuster" not in got[False][0]
    tools, fs = got[True]
    assert tools["gobuster"].status == "ok" and tools["sqlmap"].status == "skipped" and "disposable" in tools["sqlmap"].detail
    hit = [f for f in fs if "/backup.sql" in f["url"]]
    assert hit and not [f for f in fs if f["url"].endswith("/robots.txt") and f["source"] == "aegis-hidden-pages"]
    srv.shutdown()


@pytest.mark.skipif(not shutil.which("nmap"), reason="nmap not installed")
def test_real_nmap_reads_a_greeting():
    import socketserver
    import threading

    class G(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.sendall(b"220 (vsFTPd 2.3.4)\r\n")
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), G)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    n = Nmap(); n.ports = str(srv.server_address[1])
    r = asyncio.run(n.run("127.0.0.1", 50, "active_safe"))
    items, _ = vulns.port_stack(r.assets)
    fs = exploits.version_findings(items, set(), "127.0.0.1", "")
    assert [f.cve for f in fs] == [["CVE-2011-2523"]]
    srv.shutdown()
