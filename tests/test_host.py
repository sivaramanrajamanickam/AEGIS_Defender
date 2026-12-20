import json, time
from pathlib import Path

from aegis.host import analyze as A, runner
from aegis.db import Store
from aegis import report, remediation

WIN_WEAK = {
    "meta": {"collector": "aegis-windows", "hostname": "CLIENT-PC", "is_admin": True},
    "os": {"caption": "Windows 10 Pro", "build": 19045, "edition": "Professional"},
    "firewall": [{"name": "Public", "enabled": "False", "default_inbound": "Block"}, {"name": "Private", "enabled": "True"}],
    "defender": {"present": True, "realtime": False, "antivirus": True, "signature_age_days": 30, "tamper_protected": False},
    "antivirus_products": [{"name": "Windows Defender", "state": 1}],
    "threat_names": [{"threat_id": 2147, "name": "Trojan:Win32/Test", "active": True}],
    "bitlocker": [{"mount": "C:", "status": "FullyDecrypted", "protection": "Off"}],
    "secure_boot": False,
    "smb": {"smb1": True, "smb1_registry": None, "require_signing": False},
    "rdp": {"deny_connections": 0, "nla": 0, "port": 3389},
    "uac": {"enable_lua": 1, "consent_admin": 0},
    "credential_protection": {"wdigest": 1, "lm_compat": 1, "lsa_ppl": 0},
    "name_resolution": {"llmnr_policy": None, "netbios_enabled_adapters": ["Ethernet"]},
    "local_users": [{"name": "Administrator", "enabled": True, "sid": "S-1-5-21-1-501", "password_required": True},
                    {"name": "Guest", "enabled": True, "sid": "S-1-5-21-1-501x", "password_required": False}],
    "local_admins": [{"name": "A"}, {"name": "B"}, {"name": "C"}],
    "updates": {"last_hotfix": "2025-01-01", "last_hotfix_id": "KB1", "pending": [{"title": "Cumulative", "severity": "Critical"}]},
    "listening": [{"proto": "tcp", "address": "0.0.0.0", "port": 3306, "process": "mysqld", "path": "C:\\Program Files\\MySQL\\mysqld.exe"},
                  {"proto": "tcp", "address": "0.0.0.0", "port": 4444, "process": "svc", "path": "C:\\Users\\bob\\AppData\\Local\\Temp\\svc.exe"},
                  {"proto": "tcp", "address": "0.0.0.0", "port": 3389, "process": "svchost"},
                  {"proto": "tcp", "address": "127.0.0.1", "port": 5432, "process": "postgres"}],
    "connections": [{"local_address": "10.0.0.5", "local_port": 3389, "remote_address": "8.8.4.4", "remote_port": 50123, "process": "svchost"},
                    {"local_address": "10.0.0.5", "local_port": 50000, "remote_address": "93.184.216.34", "remote_port": 4444, "process": "svc", "path": "C:\\Users\\bob\\AppData\\Local\\Temp\\svc.exe"}]
                   + [{"local_address": "10.0.0.5", "local_port": 51000 + i, "remote_address": "93.184.216.35", "remote_port": 443, "process": "x"} for i in range(30)],
    "shares": [{"name": "Data", "path": "D:\\Data", "access": ["Everyone:Full:Allow"]}],
    "autoruns": [{"where": "HKCU Run", "name": "upd", "command": "C:\\Users\\bob\\AppData\\Roaming\\upd.exe"}],
    "scheduled_tasks": [{"name": "t", "path": "\\", "user": "SYSTEM", "run_level": "Highest", "actions": ["powershell -enc AAAA"]}],
    "services_unquoted": [{"name": "svcx", "path": "C:\\Program Files\\Some App\\a.exe", "account": "LocalSystem", "start": "Auto"}],
    "not_assessed": [{"check": "Pending Windows updates", "reason": "x"}],
}
LNX_WEAK = {
    "meta": {"collector": "aegis-linux", "hostname": "web01", "is_root": True},
    "os": {"pretty": "Ubuntu 20.04"},
    "ssh": {"installed": True, "source": "sshd -T", "effective": {"permitrootlogin": "yes", "passwordauthentication": "yes", "maxauthtries": "10"}},
    "firewall": {"ufw_enabled": False, "firewalld_active": False, "nftables_active": False, "nft_rules": 0, "iptables_rules": 0, "iptables_input_policy": "ACCEPT"},
    "listening": [{"proto": "tcp", "address": "0.0.0.0", "port": 6379, "process": "redis-server", "path": "/usr/bin/redis-server"},
                  {"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd"}, {"proto": "tcp", "address": "0.0.0.0", "port": 31337, "process": "x", "path": "/tmp/.x/x"}],
    "connections": [{"local_address": "10.0.0.2", "local_port": 22, "remote_address": "45.33.32.156", "remote_port": 40000, "process": "sshd"}],
    "users": {"uid0": ["root", "toor"], "empty_password": ["test"]}, "sudo_nopasswd": ["deploy ALL=(ALL) NOPASSWD: ALL"],
    "sysctl": {"kernel/randomize_va_space": "0", "net/ipv4/tcp_syncookies": "0"}, "updates": {"manager": "apt", "pending": 12, "pending_security": 7, "auto_updates": False, "reboot_required": True},
    "disk_encryption": False, "apparmor": False, "selinux": {"present": False, "enforcing": False}, "intrusion_prevention": {"fail2ban": False, "crowdsec": False},
    "world_writable_etc": ["/etc/passwd"], "suid_unusual": ["/tmp/rootme"], "docker_socket": {"exists": True, "mode": "0o666"}, "cron_world_writable": [], "time_sync": "no", "not_assessed": [],
}


def rules(fs): return {f.rule_id for f in fs}


def test_windows_analysis():
    fs, na = A.analyze(WIN_WEAK); r = rules(fs)
    for x in ["host:win:os-eol", "host:win:firewall-off:Public", "host:win:av-realtime-off", "host:win:threat-active:2147", "host:win:bitlocker-off", "host:win:secureboot-off",
              "host:win:smb1", "host:win:rdp-no-nla", "host:win:uac-silent", "host:win:wdigest", "host:win:ntlmv1", "host:win:llmnr", "host:win:builtin-admin", "host:win:many-admins",
              "host:win:updates-stale", "host:win:updates-pending", "host:win:db-exposed:3306", "host:win:share-everyone:Data", "host:win:autorun-userdir:upd",
              "host:win:task-suspicious:t", "host:win:unquoted-service:svcx",
              "host:win:listener-userdir:4444", "host:win:listener-suspicious:4444", "host:win:conn-inbound:3389:8.8.4.4", "host:win:conn-suspicious-port:4444", "host:win:conn-many:93.184.216.35"]:
        assert x in r, f"missing {x}; got {sorted(r)}"
    assert "host:win:db-exposed:5432" not in r          # loopback only
    assert any(n["check"] == "Pending Windows updates" for n in na)


def test_unreadable_is_not_a_weakness():
    d = json.loads(json.dumps(WIN_WEAK))
    for k in ("bitlocker", "secure_boot", "tpm"): d.pop(k, None)
    d["meta"]["is_admin"] = False
    r = rules(A.analyze(d)[0])
    assert "host:win:bitlocker-off" not in r and "host:win:secureboot-off" not in r


def test_linux_analysis():
    fs, na = A.analyze(LNX_WEAK); r = rules(fs)
    for x in ["host:lnx:ssh-root-login", "host:lnx:ssh-password-auth", "host:lnx:ssh-maxauth", "host:lnx:no-firewall", "host:lnx:db-exposed:6379", "host:lnx:uid0", "host:lnx:empty-password",
              "host:lnx:sudo-nopasswd", "host:lnx:aslr", "host:lnx:syncookies", "host:lnx:updates-security", "host:lnx:reboot-required", "host:lnx:no-auto-updates", "host:lnx:no-disk-encryption",
              "host:lnx:no-mac", "host:lnx:no-bruteforce-protection", "host:lnx:etc-world-writable", "host:lnx:suid-unusual", "host:lnx:docker-sock", "host:lnx:no-ntp",
              "host:lnx:listener-suspicious:31337", "host:lnx:conn-inbound:22:45.33.32.156"]:
        assert x in r, f"missing {x}; got {sorted(r)}"


def test_ports_listed_as_assets():
    rows = A.open_port_assets(WIN_WEAK)
    assert any(a["value"] == "tcp/3306" and a["exposure"] == "network" and a["service"] == "MySQL/MariaDB" for a in rows)
    assert any(a["value"] == "tcp/5432" and a["exposure"] == "local only" for a in rows)


def test_every_host_rule_has_a_real_guide():
    fs = A.analyze(WIN_WEAK)[0] + A.analyze(LNX_WEAK)[0]
    for f in fs:
        g = remediation.guide_for(f.to_dict())
        assert g["steps"] and g["steps"] != [f.remediation] or f.rule_id.startswith("lynis"), f.rule_id
        assert g["why"] != (f.impact or "See evidence."), f"fallback guide used for {f.rule_id}"


def test_host_scan_end_to_end(tmp_path):
    st = Store(f"sqlite:///{tmp_path/'h.db'}")
    sid = runner.run_host_audit(st, WIN_WEAK, "Owner", "Own laptop audit ref OWN-1", check_cves=False)
    fs = st.findings(sid)
    assert len(fs) > 20
    html = report.html_report(st, sid)
    assert "CLIENT-PC" in html and "tcp/3306" not in "" and "Fix" in html
    cov = json.loads(st.get_scan(sid).coverage_json)
    assert {r["id"]: r["status"] for r in cov["rows"]}["host-config"] == "tested"
    assert {r["id"]: r["status"] for r in cov["rows"]}["host-apps"] == "not_run"


def test_import_roundtrip(tmp_path):
    p = tmp_path / "x.json"; p.write_text(json.dumps(LNX_WEAK))
    assert runner.load_report(str(p))["meta"]["hostname"] == "web01"
    (tmp_path / "bad.json").write_text("{}")
    try:
        runner.load_report(str(tmp_path / "bad.json")); assert False
    except runner.HostError:
        pass


def test_malware_path_scan(tmp_path):
    (tmp_path / "wp-content" / "uploads").mkdir(parents=True)
    (tmp_path / "wp-content" / "uploads" / "x.php").write_text("<?php eval(base64_decode($_POST['a'])); ?>")
    (tmp_path / "ok.php").write_text("<?php echo 'hello'; ?>")
    (tmp_path / "s.js").write_text("var u='https://coinhive.com/lib/coinhive.min.js';")
    fs, tools, _ = runner.malware_scan(str(tmp_path), "h")
    r = rules(fs)
    assert any(x.startswith("malware:php-eval-decode") for x in r) and any(x.startswith("malware:php-in-uploads") for x in r) and any(x.startswith("malware:js-miner") for x in r)
    assert not any("ok.php" in (f.url or "") for f in fs)


def test_clamscan_and_lynis_parsers():
    fs = runner.parse_clamscan("/tmp/a/eicar.com: Win.Test.EICAR_HDB-1 FOUND\nnothing\n", "h")
    assert fs and fs[0].severity == "high" and "EICAR" in fs[0].impact
    lf = runner.parse_lynis("warning[]=AUTH-9286|Found no password policy|-|\nsuggestion[]=KRNL-6000|Check sysctl|net.ipv4.x|\n", "h")
    assert {f.rule_id for f in lf} == {"lynis:AUTH-9286", "lynis:KRNL-6000"}


def test_linux_collector_runs_here():
    from aegis.host import collect_linux
    d = collect_linux.collect()
    assert d["meta"]["collector"] == "aegis-linux" and "listening" in d and "connections" in d
    fs, na = A.analyze(d)
    assert isinstance(fs, list)


def test_collectors_folder_matches_package():
    root = Path(__file__).parent.parent
    for n in ("collect_windows.ps1", "collect_linux.py"):
        assert (root / "collectors" / n).read_bytes() == (root / "aegis" / "host" / n).read_bytes(), f"{n}: run `python tools/sync_collectors.py`"


def test_api_host_import(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    import aegis.api as api
    monkeypatch.setattr(api, "store", Store(f"sqlite:///{tmp_path/'a.db'}")); monkeypatch.setattr(api, "TOKEN", "t")
    c = TestClient(api.app); h = {"Authorization": "Bearer t"}
    r = c.post("/api/host/audit", headers=h, json={"offline": True, "report": LNX_WEAK, "authorised_by": "Client", "statement": "Written consent ref X-1"})
    assert r.status_code == 200, r.text
    d = c.get(f"/api/scans/{r.json()['scan_id']}", headers=h).json()
    assert any(a["type"] == "open_port" for a in d["assets"]) and any(f["rule_id"].startswith("host:lnx") for f in d["findings"])
    assert c.post("/api/host/audit", headers=h, json={"report": {"meta": {}}}).status_code == 400


def test_windows_server_not_judged_by_client_eol_table():
    d = json.loads(json.dumps(WIN_WEAK)); d["os"] = {"caption": "Microsoft Windows Server 2025 Datacenter", "build": 26100, "edition": "ServerDatacenter"}
    fs, na = A.analyze(d)
    assert "host:win:os-eol" not in rules(fs) and any("Windows Server" in n["reason"] or "Windows 10/11" in n["reason"] for n in na)
