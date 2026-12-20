"""Turn collector JSON (Windows or Linux) into Findings. Pure functions: testable on any OS with fixture data.

Rules of the road: a setting we could NOT read is never reported as a weakness (it goes to `not_assessed`);
a setting we read directly is 'confirmed'; judgement items (who is admin, which tasks are suspicious) are 'needs_manual'.
"""
from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path

from ..models import Finding, Verification as V

CONF, MAN, LIKELY = V.CONFIRMED.value, V.NEEDS_MANUAL.value, V.LIKELY.value
EOL_FILE = Path(__file__).with_name("win_eol.json")

RISKY_PORTS = {21: "FTP", 23: "Telnet", 69: "TFTP", 135: "RPC endpoint mapper", 139: "NetBIOS", 445: "SMB file sharing", 3389: "Remote Desktop", 5900: "VNC",
               5985: "WinRM (HTTP)", 5986: "WinRM (HTTPS)", 111: "rpcbind", 2049: "NFS", 512: "rexec", 513: "rlogin", 514: "rsh"}
DB_PORTS = {1433: "SQL Server", 3306: "MySQL/MariaDB", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 5984: "CouchDB", 1521: "Oracle DB"}
USER_WRITABLE = re.compile(r"(?i)\\(users\\[^\\]+\\(appdata|downloads|desktop|documents)|temp|programdata)\\|%temp%|%appdata%|\\windows\\temp\\|/tmp/|/var/tmp/|/dev/shm/")


def _b(v) -> bool | None:
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("true", "1", "yes", "enabled")


def _f(host: str, title: str, rule: str, sev: str, ver: str = CONF, evidence: str = "", impact: str = "", fix: str = "", cwe=None, conf="high") -> Finding:
    return Finding(title=title, category="host-hardening", severity=sev, asset=host, url=f"host://{host}", source="aegis-host", rule_id=rule,
                   evidence=evidence[:400], impact=impact, remediation=fix, verification=ver, confidence=conf, cwe=cwe or [])


SUSPICIOUS_PORTS = {4444: "Metasploit default", 5555: "Android debug / common RAT", 31337: "classic backdoor port", 1337: "common backdoor/leet port", 6667: "IRC (botnet C2)",
                    6697: "IRC over TLS (botnet C2)", 12345: "NetBus backdoor", 54321: "Back Orifice", 9001: "Tor relay / common C2", 8333: "Bitcoin node (miner?)", 3333: "crypto-mining pool", 14444: "Monero mining pool", 4000: "common RAT"}
ADMIN_INBOUND = {22: "SSH", 3389: "Remote Desktop", 5900: "VNC", 23: "Telnet", 445: "SMB", 139: "NetBIOS", 135: "RPC", 5985: "WinRM", 5986: "WinRM"}


def _public(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    return a.is_global


def network_findings(d: dict, prefix: str, h: str) -> list[Finding]:
    """Open ports + live connections: who is connected to this machine, and where is it talking to?"""
    out: list[Finding] = []
    listen = d.get("listening") or []
    lports = {p["port"]: p for p in listen if p.get("address") not in ("127.0.0.1", "::1") and p.get("port")}
    conns = d.get("connections") or []
    seen: set = set()
    for c in conns:
        rip, rport, lport = c.get("remote_address", ""), c.get("remote_port"), c.get("local_port")
        if not _public(rip):
            continue
        if lport in lports and lport in ADMIN_INBOUND | DB_PORTS and ("in", lport, rip) not in seen:
            seen.add(("in", lport, rip))
            name = (ADMIN_INBOUND | DB_PORTS)[lport]
            sev = "high" if lport not in (22,) else "medium"
            out.append(_f(h, f"Internet address {rip} is connected to {name} (port {lport}) right now", f"{prefix}:conn-inbound:{lport}:{rip}", sev, MAN,
                          f"{rip}:{rport} -> local port {lport} ({c.get('process') or 'unknown program'})",
                          "A remote machine on the public internet has an open session to an administration/database service. Legitimate if it is you or your staff; otherwise it is an intrusion in progress.",
                          "Identify the remote address (whois / ask the owner). If unexpected: block it at the firewall, change passwords/keys, and review logins. Then close the port to the internet or put it behind a VPN."))
        if rport in SUSPICIOUS_PORTS and ("bad", rport, c.get("process")) not in seen:
            seen.add(("bad", rport, c.get("process")))
            out.append(_f(h, f"Connection to {rip} on port {rport} ({SUSPICIOUS_PORTS[rport]}) by {c.get('process') or 'unknown program'}", f"{prefix}:conn-suspicious-port:{rport}", "high", MAN,
                          f"{c.get('local_address')}:{c.get('local_port')} -> {rip}:{rport}; program {c.get('path') or c.get('process')}",
                          "This port is commonly used by malware command-and-control, remote-access trojans or crypto miners. Some legitimate software also uses it.",
                          "Identify the program (path in evidence), check its publisher/signature, and scan the machine. If unknown, disconnect the machine from the network and investigate."))
        if USER_WRITABLE.search(c.get("path") or "") and ("udir", c.get("process")) not in seen:
            seen.add(("udir", c.get("process")))
            out.append(_f(h, f"A program in a user-writable folder is talking to the internet: {c.get('process')}", f"{prefix}:conn-userdir:{c.get('process')}", "medium", MAN,
                          f"{c.get('path')} -> {rip}:{rport}", "Malware often runs from Temp/AppData/Downloads. Many legitimate apps (Teams, Spotify, Discord) also live in AppData, so verify.",
                          "Check the file's digital signature/publisher; submit its hash to a scanner; remove it if unknown."))
    # many connections to one public host: beaconing / exfiltration / flooding candidate
    from collections import Counter
    cnt = Counter(c.get("remote_address") for c in conns if _public(c.get("remote_address", "")))
    for ip, n in cnt.items():
        if n >= 25:
            out.append(_f(h, f"{n} simultaneous connections to a single internet address ({ip})", f"{prefix}:conn-many:{ip}", "low", MAN, f"{n} established sessions to {ip}",
                          "Can indicate large data transfer, a leak, a download manager/torrent client, or malware. Normal for cloud sync and CDNs.", "Identify the programs involved (evidence shows the first ones) and the address owner."))
    # listeners from unusual folders / unknown owners
    for p in listen:
        if p.get("address") in ("127.0.0.1", "::1"):
            continue
        if USER_WRITABLE.search(p.get("path") or ""):
            out.append(_f(h, f"A program in a user-writable folder is accepting connections on port {p.get('port')}: {p.get('process')}", f"{prefix}:listener-userdir:{p.get('port')}", "high", MAN,
                          f"{p.get('path')} listening on {p.get('address')}:{p.get('port')}", "Backdoors and remote-access trojans listen from such folders.", "Verify the program; kill and remove it if unknown; scan the machine."))
        if p.get("port") in SUSPICIOUS_PORTS:
            out.append(_f(h, f"Port {p.get('port')} ({SUSPICIOUS_PORTS[p['port']]}) is open for incoming connections", f"{prefix}:listener-suspicious:{p.get('port')}", "high", MAN,
                          f"{p.get('address')}:{p.get('port')} {p.get('process') or ''}", "A well-known backdoor/malware port is open.", "Identify the program owning the port and remove it; block the port at the firewall."))
    return out


def open_port_assets(d: dict) -> list[dict]:
    rows, seen = [], set()
    for p in d.get("listening") or []:
        key = (p.get("proto"), p.get("port"), p.get("address") in ("127.0.0.1", "::1"))
        if key in seen:
            continue
        seen.add(key)
        rows.append({"type": "open_port", "value": f"{p.get('proto', 'tcp')}/{p.get('port')}", "exposure": "local only" if p.get("address") in ("127.0.0.1", "::1") else "network",
                     "service": RISKY_PORTS.get(p.get("port")) or DB_PORTS.get(p.get("port")) or "", "process": p.get("process") or "", "address": p.get("address")})
    return rows


def analyze(data: dict) -> tuple[list[Finding], list[dict]]:
    kind = (data.get("meta") or {}).get("collector", "")
    if kind == "aegis-windows":
        return _windows(data)
    if kind == "aegis-linux":
        return _linux(data)
    raise ValueError("Unrecognised host report (expected collector 'aegis-windows' or 'aegis-linux')")


def _lines(not_assessed) -> list[dict]:
    out = []
    for n in not_assessed or []:
        out.append({"check": n.get("check", ""), "reason": n.get("reason", "")})
    return out


# ----------------------------------------------------------------------------------------------------------------------------
def _eol(build: int, edition: str):
    try:
        table = json.loads(EOL_FILE.read_text())
    except Exception:
        return None
    row = table["builds"].get(str(build))
    if not row:
        return None
    managed = (edition or "").lower() in ("enterprise", "education", "professionalworkstation", "enterprises", "iotenterprise", "serverrdsh") or "enterprise" in (edition or "").lower() or "education" in (edition or "").lower()
    return row["name"], (row["enterprise_end"] if managed else row["home_pro_end"]), table.get("verified", "")


def _windows(d: dict) -> tuple[list[Finding], list[dict]]:
    out: list[Finding] = []
    h = d["meta"]["hostname"]
    na = _lines(d.get("not_assessed"))
    osd = d.get("os") or {}
    build = int(osd.get("build") or 0)
    ed = osd.get("edition") or ""

    # Support status
    caption = str(osd.get("caption") or "")
    e = _eol(build, ed) if re.search(r"Windows (10|11)\b", caption) else None   # Windows Server shares build numbers but has its own lifecycle
    if e:
        name, end, verified = e
        if end and end < dt.date.today().isoformat():
            out.append(_f(h, f"{name} is past its end of servicing ({end}): no regular security updates (unless on Extended Security Updates)", "host:win:os-eol", "high", LIKELY,
                          f"{osd.get('caption')} build {build}; end of servicing {end} (date table last verified {verified}; confirm at Microsoft Lifecycle)",
                          "New vulnerabilities in the operating system will never be patched for this version.",
                          "Upgrade to a supported Windows 11 release. Windows 10 PCs enrolled in Extended Security Updates (ESU) still get patches - AEGIS cannot see ESU enrolment, so check Windows Update."))
    elif not re.search(r"Windows (10|11)\b", caption) and caption:
        na.append({"check": "Operating-system support status", "reason": f"{caption}: AEGIS only knows Windows 10/11 lifecycle dates - check Microsoft Lifecycle"})
    elif build and re.search(r"Windows (10|11)\b", caption):
        na.append({"check": "Windows version support status", "reason": f"build {build} not in AEGIS table - check Microsoft lifecycle manually"})

    # Firewall
    for p in d.get("firewall") or []:
        if _b(p.get("enabled")) is False or str(p.get("enabled")).strip() == "0":
            out.append(_f(h, f"Windows Firewall is OFF for the {p.get('name')} profile", f"host:win:firewall-off:{p.get('name')}", "high" if str(p.get("name")).lower() != "domain" else "medium",
                          evidence=f"profile {p.get('name')} enabled={p.get('enabled')}", impact="Every listening service is directly reachable from the network.",
                          fix="Turn the firewall on for all profiles."))
    # Antivirus
    df = d.get("defender") or {}
    other_av = [a for a in d.get("antivirus_products") or [] if "defender" not in str(a.get("name", "")).lower()]
    if df.get("present"):
        if _b(df.get("realtime")) is False and not other_av:
            out.append(_f(h, "Real-time antivirus protection is switched off", "host:win:av-realtime-off", "high", evidence=f"Defender realtime={df.get('realtime')}; no other AV product registered",
                          impact="Malware can run without being blocked.", fix="Turn on Real-time protection (and Tamper Protection) in Windows Security."))
        age = df.get("signature_age_days")
        if isinstance(age, (int, float)) and age > 7 and _b(df.get("antivirus")) is not False:
            out.append(_f(h, f"Antivirus signatures are {int(age)} days old", "host:win:av-signatures-old", "medium", evidence=f"signature age {age} days",
                          impact="New malware families are not recognised.", fix="Run Windows Update / `Update-MpSignature`; check that the device can reach Microsoft update servers."))
        if _b(df.get("tamper_protected")) is False and not other_av:
            out.append(_f(h, "Defender Tamper Protection is off", "host:win:av-tamper-off", "low", evidence="IsTamperProtected=False",
                          impact="Malware (or a user) can disable protection silently.", fix="Windows Security > Virus & threat protection > Manage settings > Tamper Protection: On."))
    elif not other_av:
        out.append(_f(h, "No antivirus product detected", "host:win:av-none", "high", MAN, "Defender data unavailable and no AV registered in Security Center", "No malware protection.", "Enable Microsoft Defender or install a reputable AV."))
    for t in d.get("threat_names") or []:
        if _b(t.get("active")):
            out.append(_f(h, f"Defender reports an ACTIVE threat: {t.get('name')}", f"host:win:threat-active:{t.get('threat_id')}", "critical", CONF, f"threat id {t.get('threat_id')} active=True",
                          "Malware is present on this computer right now.", "Isolate the PC from the network, run a Defender Offline scan, and investigate before reconnecting."))
    # Disk encryption
    bl = d.get("bitlocker")
    if bl is not None:
        sysdrive = [v for v in bl if str(v.get("mount", "")).upper().startswith("C")]
        for v in sysdrive or bl[:1]:
            if str(v.get("protection", "")).lower() in ("off", "0") or str(v.get("status", "")).lower() == "fullydecrypted":
                out.append(_f(h, f"Disk {v.get('mount')} is not encrypted (BitLocker off)", "host:win:bitlocker-off", "high", evidence=f"{v.get('mount')} status={v.get('status')} protection={v.get('protection')}",
                              impact="If the laptop is lost or stolen, anyone can read the data by removing the drive.", fix="Enable BitLocker (or Device Encryption) and store the recovery key safely."))
    if d.get("secure_boot") is False:
        out.append(_f(h, "Secure Boot is disabled", "host:win:secureboot-off", "medium", evidence="Confirm-SecureBootUEFI = False", impact="Bootkits can load before Windows.", fix="Enable Secure Boot in UEFI firmware settings."))
    if (d.get("tpm") is not None) and _b((d.get("tpm") or {}).get("present")) is False:
        out.append(_f(h, "No TPM detected", "host:win:tpm-missing", "low", MAN, "TpmPresent=False", "BitLocker/Windows Hello are weaker without a TPM; Windows 11 requires TPM 2.0.", "Enable fTPM/PTT in firmware if available."))
    # SMB
    smb = d.get("smb") or {}
    if _b(smb.get("smb1")) or str(smb.get("smb1_registry")) == "1":
        out.append(_f(h, "SMBv1 is enabled", "host:win:smb1", "high", evidence=f"EnableSMB1Protocol={smb.get('smb1')} registry={smb.get('smb1_registry')}",
                      impact="SMBv1 is the protocol attacked by EternalBlue / WannaCry-class worms.", fix="Disable the SMB 1.0 feature and server.", cwe=["CWE-1104"]))
    if _b(smb.get("require_signing")) is False and str(smb.get("require_signing_registry")) != "1" and d.get("shares"):
        out.append(_f(h, "SMB signing is not required while folders are shared", "host:win:smb-signing", "low", evidence="RequireSecuritySignature=False", impact="Allows SMB relay/tampering on the local network.", fix="Require SMB signing."))
    # RDP
    rdp = d.get("rdp") or {}
    if str(rdp.get("deny_connections")) == "0":
        listening_rdp = any(p.get("port") == int(rdp.get("port") or 3389) and p.get("address") not in ("127.0.0.1", "::1") for p in d.get("listening") or [])
        if str(rdp.get("nla")) != "1":
            out.append(_f(h, "Remote Desktop is enabled without Network Level Authentication", "host:win:rdp-no-nla", "high", evidence="fDenyTSConnections=0, UserAuthentication!=1",
                          impact="Pre-authentication attacks and brute force are easier.", fix="Require NLA for Remote Desktop, or disable RDP if not needed."))
        out.append(_f(h, "Remote Desktop is enabled", "host:win:rdp-enabled", "medium" if listening_rdp else "low", MAN, f"port {rdp.get('port')}; listening on network={listening_rdp}",
                      "RDP is a top ransomware entry point when exposed or protected by weak passwords.", "Disable it if unused; otherwise restrict by firewall/VPN and enforce MFA + account lockout."))
    # UAC
    uac = d.get("uac") or {}
    if str(uac.get("enable_lua")) == "0":
        out.append(_f(h, "User Account Control (UAC) is disabled", "host:win:uac-off", "high", evidence="EnableLUA=0", impact="Programs run with full admin rights without any prompt.", fix="Set EnableLUA=1 and reboot."))
    elif str(uac.get("consent_admin")) == "0":
        out.append(_f(h, "UAC elevates administrators silently (no prompt)", "host:win:uac-silent", "medium", evidence="ConsentPromptBehaviorAdmin=0", impact="Malware running as an admin user gains full control with no warning.", fix="Set 'Prompt for consent on the secure desktop' (value 2)."))
    # credential protection
    cp = d.get("credential_protection") or {}
    if str(cp.get("wdigest")) == "1":
        out.append(_f(h, "WDigest stores plaintext passwords in memory", "host:win:wdigest", "high", evidence="UseLogonCredential=1", impact="Credential-dumping tools can read passwords directly.", fix="Set UseLogonCredential to 0."))
    if cp.get("lm_compat") is not None and int(cp["lm_compat"]) < 3:
        out.append(_f(h, "Legacy LM/NTLMv1 authentication is allowed", "host:win:ntlmv1", "medium", evidence=f"LmCompatibilityLevel={cp['lm_compat']}", impact="Weak challenge-response hashes can be cracked quickly.", fix="Set LmCompatibilityLevel to 5 (NTLMv2 only)."))
    if str(cp.get("lsa_ppl")) not in ("1", "2") and int(osd.get("build") or 0) >= 22000:
        out.append(_f(h, "LSASS protection (RunAsPPL) is not enabled", "host:win:lsa-ppl", "low", MAN, f"RunAsPPL={cp.get('lsa_ppl')}", "Makes credential theft from memory easier.", "Enable LSA protection (Windows Security > Device security > Core isolation)."))
    nr = d.get("name_resolution") or {}
    if str(nr.get("llmnr_policy")) != "0":
        out.append(_f(h, "LLMNR name resolution is allowed", "host:win:llmnr", "low", evidence=f"EnableMulticast={nr.get('llmnr_policy')} (0 = disabled)", impact="Attackers on the LAN can spoof names and capture password hashes (Responder).", fix="Disable LLMNR via policy/registry."))
    if nr.get("netbios_enabled_adapters"):
        out.append(_f(h, "NetBIOS over TCP/IP is enabled", "host:win:netbios", "low", evidence=", ".join(nr["netbios_enabled_adapters"])[:200], impact="Name-poisoning attacks on the local network.", fix="Disable NetBIOS over TCP/IP on adapters."))
    # accounts
    for u in d.get("local_users") or []:
        if _b(u.get("enabled")) and str(u.get("sid", "")).endswith("-501"):
            out.append(_f(h, "Built-in Administrator account is enabled", "host:win:builtin-admin", "medium", evidence=f"{u.get('name')} enabled", impact="A well-known account name is a brute-force target.", fix="Disable it and use a named admin account."))
        if _b(u.get("enabled")) and str(u.get("sid", "")).endswith("-501") is False and _b(u.get("password_required")) is False:
            out.append(_f(h, f"Account '{u.get('name')}' is enabled without a password requirement", "host:win:no-password-required", "high", evidence=f"PasswordRequired=False for {u.get('name')}", impact="Anyone can sign in locally or via shares.", fix="Require a password or disable the account."))
        if _b(u.get("enabled")) and str(u.get("sid", "")).endswith("-501") is False and str(u.get("name")).lower() == "guest":
            out.append(_f(h, "Guest account is enabled", "host:win:guest", "medium", evidence="Guest enabled", impact="Unauthenticated access to resources.", fix="Disable the Guest account."))
    admins = [a for a in d.get("local_admins") or []]
    if len(admins) > 2:
        out.append(_f(h, f"{len(admins)} members of the local Administrators group", "host:win:many-admins", "low", MAN, "; ".join(a["name"] for a in admins)[:300],
                      "Every admin account is a high-value target.", "Remove daily-use accounts from Administrators; use a separate admin account."))
    # updates
    up = d.get("updates") or {}
    if up.get("last_hotfix"):
        age = (dt.date.today() - dt.date.fromisoformat(up["last_hotfix"])).days
        if age > 60:
            out.append(_f(h, f"No Windows update recorded for {age} days", "host:win:updates-stale", "high" if age > 120 else "medium", LIKELY,
                          f"last hotfix {up.get('last_hotfix_id')} on {up['last_hotfix']}", "Missing security patches (Get-HotFix can miss some update types, so verify in Windows Update).", "Open Windows Update, install all updates and reboot."))
    else:
        na.append({"check": "Last Windows update date", "reason": "no hotfix history readable"})
    if up.get("pending"):
        crit = [p for p in up["pending"] if str(p.get("severity", "")).lower() in ("critical", "important")]
        out.append(_f(h, f"{len(up['pending'])} Windows updates are waiting to be installed ({len(crit)} critical/important)", "host:win:updates-pending", "high" if crit else "medium", CONF,
                      "; ".join(p.get("title", "") for p in up["pending"][:3])[:300], "Known vulnerabilities remain open.", "Install pending updates and reboot."))
    if str(up.get("auto_update_disabled")) == "1":
        out.append(_f(h, "Automatic Windows updates are disabled by policy", "host:win:autoupdate-off", "medium", evidence="NoAutoUpdate=1", impact="Patches depend on someone remembering.", fix="Enable automatic updates."))
    # network exposure
    seen = set()
    for p in d.get("listening") or []:
        addr, port = p.get("address"), p.get("port")
        if addr in ("127.0.0.1", "::1") or port in seen:
            continue
        if port in DB_PORTS:
            seen.add(port)
            out.append(_f(h, f"{DB_PORTS[port]} is listening on the network (port {port})", f"host:win:db-exposed:{port}", "high", MAN, f"{addr}:{port} process={p.get('process')}", "Databases should be reachable only from the application that needs them.", "Bind to 127.0.0.1 or firewall the port."))
        elif port in RISKY_PORTS and port not in (135, 139, 445, 3389):
            seen.add(port)
            out.append(_f(h, f"{RISKY_PORTS[port]} is listening on the network (port {port})", f"host:win:port-exposed:{port}", "medium", MAN, f"{addr}:{port} process={p.get('process')}", "Legacy or remote-administration service reachable from the network.", "Disable the service or firewall the port."))
    for s in d.get("shares") or []:
        if any(re.match(r"(?i)^(everyone|anonymous logon|nt authority\\anonymous logon):", a) and "allow" in a.lower() for a in s.get("access") or []):
            out.append(_f(h, f"Network share '{s['name']}' is open to Everyone", f"host:win:share-everyone:{s['name']}", "high", evidence=f"{s.get('path')}: {'; '.join(s.get('access', []))[:200]}", impact="Anyone on the network can read or change these files.", fix="Remove Everyone from share and NTFS permissions; grant named users only."))
    # persistence / services
    for a in d.get("autoruns") or []:
        if USER_WRITABLE.search(a.get("command", "")):
            out.append(_f(h, f"Startup entry runs from a user-writable folder: {a.get('name')}", f"host:win:autorun-userdir:{a.get('name')}", "medium", MAN, f"{a.get('where')}: {a.get('command')[:200]}",
                          "Malware commonly persists this way; legitimate apps (Teams, OneDrive, Spotify) also do, so check what it is.", "Verify the file's publisher/signature; remove the entry if unknown."))
    for t in d.get("scheduled_tasks") or []:
        acts = " | ".join(t.get("actions") or [])
        if USER_WRITABLE.search(acts) or re.search(r"(?i)powershell.*(-enc|-encodedcommand|downloadstring|iex)|mshta|certutil.*-urlcache|bitsadmin", acts):
            out.append(_f(h, f"Scheduled task with a suspicious action: {t.get('name')}", f"host:win:task-suspicious:{t.get('name')}", "medium", MAN, f"{t.get('path')}{t.get('name')} as {t.get('user')}: {acts[:200]}",
                          "Scheduled tasks are a common persistence mechanism.", "Verify the task with its owner; delete it if unexplained."))
    for sv in d.get("services_unquoted") or []:
        out.append(_f(h, f"Service '{sv['name']}' has an unquoted path with spaces", f"host:win:unquoted-service:{sv['name']}", "medium", LIKELY, f"{sv.get('path')[:200]} (runs as {sv.get('account')})",
                      "A local user could plant an executable earlier in the path and gain the service's privileges.", "Quote the ImagePath in the service registry key.", cwe=["CWE-428"], conf="medium"))
    # logging
    if str((d.get("powershell_logging") or {}).get("script_block")) != "1":
        out.append(_f(h, "PowerShell script-block logging is not enabled", "host:win:ps-logging", "low", MAN, "EnableScriptBlockLogging not set", "Malicious PowerShell leaves little trace.", "Enable script-block logging via Group Policy."))
    if (d.get("autoplay") or {}).get("no_drive_type_autorun") is not None and int(d["autoplay"]["no_drive_type_autorun"]) != 255:
        out.append(_f(h, "AutoRun/AutoPlay is not fully disabled", "host:win:autoplay", "low", evidence=f"NoDriveTypeAutoRun={d['autoplay']['no_drive_type_autorun']}", impact="USB-borne malware can start automatically.", fix="Set NoDriveTypeAutoRun to 255."))
    for t in d.get("threat_history") or []:
        if t.get("action_success") is False:
            out.append(_f(h, "A past malware detection was not successfully cleaned", f"host:win:threat-unresolved:{t.get('threat_id')}", "high", MAN, f"threat {t.get('threat_id')} at {t.get('when')} resources={t.get('resources')}",
                          "The malicious file may still be present.", "Run a full scan and review Protection history."))
    out += network_findings(d, "host:win", h)
    return out, na


# ----------------------------------------------------------------------------------------------------------------------------
def _linux(d: dict) -> tuple[list[Finding], list[dict]]:
    out: list[Finding] = []
    h = d["meta"]["hostname"]
    na = _lines(d.get("not_assessed"))
    ssh = (d.get("ssh") or {})
    ef = ssh.get("effective") or {}
    src = ssh.get("source") or ""
    if ssh.get("installed"):
        known = "sshd -T" in src
        def val(k, default):
            return str(ef.get(k, default)).lower()
        prl = val("permitrootlogin", "prohibit-password" if known else "prohibit-password")
        if prl in ("yes",):
            out.append(_f(h, "SSH allows direct root login with a password", "host:lnx:ssh-root-login", "high", evidence=f"PermitRootLogin {prl} ({src})", impact="The root account is a constant brute-force target.", fix="Set PermitRootLogin no (or prohibit-password) and use sudo."))
        pa = ef.get("passwordauthentication")
        if pa is not None and pa.lower() == "yes":
            out.append(_f(h, "SSH accepts password logins", "host:lnx:ssh-password-auth", "medium", evidence=f"PasswordAuthentication yes ({src})", impact="Passwords can be guessed or reused from leaks.", fix="Use key-based login and set PasswordAuthentication no (after confirming key access works)."))
        if str(ef.get("permitemptypasswords", "no")).lower() == "yes":
            out.append(_f(h, "SSH permits empty passwords", "host:lnx:ssh-empty-pw", "critical", evidence="PermitEmptyPasswords yes", impact="Accounts without a password can be logged into.", fix="Set PermitEmptyPasswords no."))
        mt = ef.get("maxauthtries")
        if mt and mt.isdigit() and int(mt) > 6:
            out.append(_f(h, f"SSH allows {mt} authentication attempts per connection", "host:lnx:ssh-maxauth", "low", evidence=f"MaxAuthTries {mt}", impact="More guesses per connection.", fix="Set MaxAuthTries 3-4."))
        if not known:
            na.append({"check": "Effective SSH configuration (Match blocks, defaults)", "reason": "needs root for `sshd -T`; config files were parsed instead"})
    fw = d.get("firewall") or {}
    active = fw.get("ufw_enabled") or fw.get("firewalld_active") or fw.get("nftables_active") or (fw.get("nft_rules") or 0) > 0 or (fw.get("iptables_rules") or 0) > 0 or fw.get("iptables_input_policy") in ("DROP", "REJECT")
    net_listen = [p for p in d.get("listening") or [] if p.get("address") not in ("127.0.0.1", "::1", "127.0.0.53", "127.0.0.54") and p.get("proto", "").startswith(("tcp", "udp"))]
    if not active and (fw.get("ufw_enabled") is not None or d["meta"].get("is_root")) and net_listen:
        out.append(_f(h, "No active host firewall found while services listen on the network", "host:lnx:no-firewall", "high", LIKELY, f"ufw={fw.get('ufw_enabled')} firewalld={fw.get('firewalld_active')} nftables={fw.get('nftables_active')}; {len(net_listen)} network listeners",
                      "Every listening service is reachable from the network.", "Enable ufw/firewalld with default-deny inbound and allow only needed ports."))
    elif not active and not d["meta"].get("is_root"):
        na.append({"check": "Firewall state", "reason": "no firewall service seen and rules need root to read"})
    seen = set()
    for p in net_listen:
        port = p.get("port")
        if port in seen:
            continue
        if port in DB_PORTS:
            seen.add(port)
            out.append(_f(h, f"{DB_PORTS[port]} is listening on the network (port {port})", f"host:lnx:db-exposed:{port}", "high", MAN, f"{p.get('address')}:{port} {p.get('process') or ''}", "Databases should only be reachable locally or from the app server.", "Bind to 127.0.0.1 / private IP and firewall the port."))
        elif port in RISKY_PORTS and port not in (22,):
            seen.add(port)
            out.append(_f(h, f"{RISKY_PORTS[port]} is listening on the network (port {port})", f"host:lnx:port-exposed:{port}", "medium", MAN, f"{p.get('address')}:{port} {p.get('process') or ''}", "Legacy or remote-administration service.", "Disable the service or firewall the port."))
    u = d.get("users") or {}
    extra0 = [x for x in u.get("uid0", []) if x != "root"]
    if extra0:
        out.append(_f(h, "Another account has UID 0 (root privileges)", "host:lnx:uid0", "critical", evidence=", ".join(extra0), impact="A hidden root-equivalent account is a classic backdoor.", fix="Investigate immediately; remove or renumber the account and review logins."))
    if u.get("empty_password"):
        out.append(_f(h, "Accounts with an empty password", "host:lnx:empty-password", "critical", evidence=", ".join(u["empty_password"])[:200], impact="Anyone can log in as these users.", fix="Set a password or lock the account (passwd -l)."))
    if d.get("sudo_nopasswd"):
        out.append(_f(h, "sudo rules allow commands without a password", "host:lnx:sudo-nopasswd", "medium", MAN, "; ".join(d["sudo_nopasswd"])[:300], "Any compromise of those accounts becomes root instantly.", "Remove NOPASSWD unless required for a specific automation, and limit to exact commands."))
    sc = d.get("sysctl") or {}
    chk = [("kernel/randomize_va_space", lambda v: v != "2", "host:lnx:aslr", "medium", "ASLR is not fully enabled", "Memory-corruption exploits are easier.", "sysctl -w kernel.randomize_va_space=2"),
           ("net/ipv4/conf/all/accept_redirects", lambda v: v == "1", "host:lnx:icmp-redirects", "low", "ICMP redirects are accepted", "Routing can be manipulated by a local attacker.", "sysctl -w net.ipv4.conf.all.accept_redirects=0"),
           ("net/ipv4/tcp_syncookies", lambda v: v == "0", "host:lnx:syncookies", "low", "TCP SYN cookies are disabled", "Easier SYN-flood denial of service.", "sysctl -w net.ipv4.tcp_syncookies=1"),
           ("kernel/kptr_restrict", lambda v: v == "0", "host:lnx:kptr", "low", "Kernel pointers are exposed to users", "Helps attackers defeat ASLR.", "sysctl -w kernel.kptr_restrict=2"),
           ("fs/protected_symlinks", lambda v: v == "0", "host:lnx:protected-symlinks", "low", "Symlink protection is off", "Enables classic /tmp symlink attacks.", "sysctl -w fs.protected_symlinks=1")]
    for key, bad, rule, sev, title, why, fix in chk:
        v = sc.get(key)
        if v is not None and bad(v):
            out.append(_f(h, title, rule, sev, evidence=f"{key.replace('/', '.')} = {v}", impact=why, fix=fix))
    up = d.get("updates") or {}
    ps = up.get("pending_security")
    if isinstance(ps, int) and ps > 0:
        out.append(_f(h, f"{ps} security updates are waiting to be installed", "host:lnx:updates-security", "high" if ps >= 5 else "medium", CONF, f"package manager: {up.get('manager')}; pending total {up.get('pending')}", "Known vulnerabilities remain unpatched.", "Run the update command for your distribution and reboot if required."))
    if up.get("reboot_required"):
        out.append(_f(h, "A reboot is required to finish installing updates", "host:lnx:reboot-required", "low", CONF, "/var/run/reboot-required exists", "Patched kernel/libraries are not yet in use.", "Schedule a reboot."))
    if up.get("manager") and up.get("auto_updates") is False:
        out.append(_f(h, "Automatic security updates are not enabled", "host:lnx:no-auto-updates", "medium", LIKELY, f"manager={up.get('manager')}", "Patching depends on manual work.", "Enable unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL/Fedora)."))
    if d.get("disk_encryption") is False:
        out.append(_f(h, "No disk encryption (LUKS) detected", "host:lnx:no-disk-encryption", "medium", LIKELY, "lsblk shows no crypt device", "Lost/stolen laptops expose all data. (Not relevant for most cloud servers.)", "Use LUKS full-disk encryption (best done at install time)."))
    if not d.get("apparmor") and not (d.get("selinux") or {}).get("enforcing"):
        out.append(_f(h, "No mandatory access control (AppArmor/SELinux) is enforcing", "host:lnx:no-mac", "low", evidence=f"apparmor={d.get('apparmor')} selinux={d.get('selinux')}", impact="A compromised service is less contained.", fix="Enable AppArmor (Debian/Ubuntu) or SELinux enforcing (RHEL/Fedora)."))
    ip = d.get("intrusion_prevention") or {}
    if ssh.get("installed") and not ip.get("fail2ban") and not ip.get("crowdsec"):
        out.append(_f(h, "No brute-force protection (fail2ban/CrowdSec) for SSH", "host:lnx:no-bruteforce-protection", "low", evidence="neither service active", impact="Unlimited password guessing against SSH.", fix="Install fail2ban or CrowdSec, or restrict SSH by firewall/VPN."))
    if d.get("world_writable_etc"):
        out.append(_f(h, "World-writable files in /etc", "host:lnx:etc-world-writable", "high", CONF, ", ".join(d["world_writable_etc"][:5]), "Any local user can change system configuration.", "chmod o-w on these files and find out who changed them."))
    if d.get("suid_unusual"):
        out.append(_f(h, "SUID programs found in temp/home folders", "host:lnx:suid-unusual", "high", LIKELY, ", ".join(d["suid_unusual"][:5]), "SUID binaries outside system directories are a classic privilege-escalation backdoor.", "Inspect and remove: `chmod u-s FILE`, then investigate how it got there."))
    ds = d.get("docker_socket") or {}
    if ds.get("exists") and ds.get("mode") and int(ds["mode"], 8) & 0o002:
        out.append(_f(h, "Docker socket is world-writable", "host:lnx:docker-sock", "critical", evidence=f"mode {ds['mode']}", impact="Any local user can become root through Docker.", fix="chmod 660 /var/run/docker.sock; limit the docker group."))
    if d.get("cron_world_writable"):
        out.append(_f(h, "Cron files are world-writable", "host:lnx:cron-writable", "high", CONF, ", ".join(d["cron_world_writable"][:4]), "Any user can inject commands run by root.", "chmod o-w and review contents."))
    if d.get("time_sync") == "no":
        out.append(_f(h, "System clock is not synchronised", "host:lnx:no-ntp", "low", evidence="NTPSynchronized=no", impact="Bad timestamps weaken logs and TLS/Kerberos.", fix="Enable systemd-timesyncd or chrony."))
    out += network_findings(d, "host:lnx", h)
    return out, na
