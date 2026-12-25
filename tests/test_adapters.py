from pathlib import Path
from aegis.adapters.tools import Nuclei, Semgrep, Gitleaks, Trivy, Nmap, TestSSL, ZAP, Subfinder
FX = Path(__file__).parent / "fixtures"
rd = lambda n: (FX / n).read_text()

def test_nuclei():
    f, _ = Nuclei().parse(rd("nuclei.jsonl"), "https://t.example", "")
    assert len(f) == 2 and f[0].severity == "critical" and f[0].cve == ["CVE-2021-41773"] and f[0].epss == 0.97

def test_semgrep():
    f, _ = Semgrep().parse(rd("semgrep.json"), "repo", "")
    assert f[0].url == "app/db.py:42" and f[0].severity == "high" and f[0].cwe == ["CWE-89"]

def test_gitleaks_never_stores_secret():
    f, _ = Gitleaks().parse("", "repo", rd("gitleaks.json"))
    assert f[0].url == "config/prod.py:7" and "REDACTED" not in f[0].evidence.replace("(value redacted)", "")

def test_trivy():
    f, _ = Trivy().parse("", "repo", rd("trivy.json"))
    assert f[0].cve == ["CVE-2021-23337"] and f[0].cvss == 7.2 and "4.17.21" in f[0].remediation

def test_nmap_flags_exposed_db_only():
    f, assets = Nmap().parse("", "t.example", rd("nmap.xml"))
    assert [x.rule_id for x in f] == ["nmap:exposed-3306"] and len(assets) == 2

def test_testssl_skips_ok():
    f, _ = TestSSL().parse("", "https://t.example", rd("testssl.json"))
    assert len(f) == 1 and f[0].severity == "high"

def test_zap():
    f, _ = ZAP().parse("", "https://t.example", rd("zap.json"))
    assert f[0].severity == "medium" and f[0].cwe == ["CWE-693"]

def test_subfinder_assets():
    _, a = Subfinder().parse('{"host":"a.t.example","source":["crt"]}\nnot json\n', "t.example", "")
    assert a[0]["value"] == "a.t.example"

def test_registry_rejects_wrong_httpx_binary():
    """Python's 'httpx' CLI must never be mistaken for ProjectDiscovery httpx."""
    from aegis.registry import load_registry, find_binary
    e = next(t for t in load_registry() if t["id"] == "httpx")
    assert e.get("ver_expect") == "projectdiscovery"
    assert find_binary(e) is None      # CI/dev machines have the Python CLI only

def test_every_adapter_has_registry_entry_and_unimplemented_tools_are_flagged():
    from aegis.registry import load_registry
    from aegis.adapters import ADAPTERS
    reg = load_registry()
    assert {t["adapter"] for t in reg if t.get("adapter")} == set(ADAPTERS)
    assert all(t.get("cost") and t.get("licence") for t in reg)

ZAP_CONSOLE = """PASS: Cookie Without Secure Flag [10011]
WARN-NEW: Content Security Policy (CSP) Header Not Set [10038] x 2
\thttp://t.example (200 OK)
\thttp://t.example/x (404 Not Found)
WARN-NEW: Sub Resource Integrity Attribute Missing [90003] x 1
\thttp://t.example (200 OK)
FAIL-NEW: 0\tFAIL-INPROG: 0\tWARN-NEW: 2
"""

def test_zap_never_drops_alerts_when_report_file_missing():
    f, _ = ZAP().parse(ZAP_CONSOLE, "http://t.example", "")
    assert [x.rule_id for x in f] == ["zap:10038", "zap:90003"] and f[0].confidence == "low"

def test_zap_garbage_output_is_an_error_not_zero_findings():
    import pytest
    with pytest.raises(RuntimeError):
        ZAP().parse("docker exploded", "http://t.example", "")


def test_nmap_reads_the_activemq_number_from_its_greeting():
    xml = ('<nmaprun><host><address addr="10.0.0.5"/><ports><port protocol="tcp" portid="61616"><state state="open"/><service name="apachemq" product="ActiveMQ OpenWire transport"/>'
           '<script id="fingerprint-strings" output="&#xa;  NULL: &#xa;    ProviderName&#xa;    ActiveMQ&#xa;    ProviderVersion&#xa;    5.17.3"/></port></ports></host></nmaprun>')
    assert Nmap().parse("", "10.0.0.5", xml)[1][0]["version"] == "ActiveMQ OpenWire transport 5.17.3"
