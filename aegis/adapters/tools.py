"""Concrete tool adapters. Each parses the tool's machine-readable output into Findings/assets."""
from __future__ import annotations

import json
import os
import re
from defusedxml import ElementTree as ET   # tool output is untrusted: block XXE/entity bombs
from urllib.parse import urlparse

from .. import kev
from ..models import Finding, Verification, Confidence
from ..modules.wire import rocketmq_version
from .base import Adapter

SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info",
       "informational": "info", "unknown": "info", "error": "high", "warning": "medium",
       "warn": "medium", "ok": "info"}


def _host(t: str) -> str:
    return urlparse(t).hostname or t


def _jsonl(text: str):
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


class Subfinder(Adapter):
    id, kind, timeout = "subfinder", "domain", 180
    categories = ["recon-subdomains"]

    def command(self, target, outfile, rps, profile):
        return ["subfinder", "-d", target, "-silent", "-oJ", "-rl", str(max(1, int(rps * 10)))]

    def parse(self, raw, target, file_text):
        assets = [{"type": "subdomain", "value": d["host"], "source": d.get("source", "")} for d in _jsonl(raw)]
        return [], assets


class HttpxPD(Adapter):
    id, kind, timeout = "httpx_pd", "url", 120
    categories = ["recon-http", "tech-fingerprint"]

    def command(self, target, outfile, rps, profile):
        return ["httpx", "-u", target, "-json", "-silent", "-tech-detect", "-title", "-web-server",
                "-status-code", "-rl", str(max(1, int(rps)))]

    def parse(self, raw, target, file_text):
        assets = []
        for d in _jsonl(raw):
            assets.append({"type": "http_service", "value": d.get("url", target), "status": d.get("status_code"),
                           "title": d.get("title", ""), "tech": d.get("tech", []), "server": d.get("webserver", "")})
        return [], assets


class Nuclei(Adapter):
    id, kind, timeout, min_profile = "nuclei", "url", 900, "active_safe"
    streams = True
    categories = ["web-known-vulns", "web-misconfig", "exposed-panels", "cve-detection"]

    def command(self, target, outfile, rps, profile):
        cmd = ["nuclei", "-u", target, "-jsonl", "-silent", "-rl", str(max(1, int(rps))), "-c", "10",
               "-timeout", "10", "-severity", "info,low,medium,high,critical",
               "-etags", "dos,fuzz,intrusive,bruteforce,rce-active"]
        if profile != "advanced":
            cmd += ["-exclude-tags", "intrusive,dos,fuzz,bruteforce"]
        return cmd

    def parse(self, raw, target, file_text):
        out = []
        for d in _jsonl(raw):
            info = d.get("info", {})
            cls = info.get("classification") or {}
            cve = cls.get("cve-id") or []
            cwe = cls.get("cwe-id") or []
            if isinstance(cve, str):
                cve = [cve]
            if isinstance(cwe, str):
                cwe = [cwe]
            ev = "\n".join(filter(None, [d.get("matched-at", ""), "; ".join(d.get("extracted-results") or []),
                                          d.get("curl-command", "")]))
            out.append(Finding(
                title=info.get("name", d.get("template-id", "nuclei finding")),
                category="known-vulnerability" if cve else "misconfiguration",
                severity=SEV.get(str(info.get("severity", "info")).lower(), "info"),
                asset=_host(d.get("host", target)), url=d.get("matched-at", target), source="nuclei",
                evidence=ev, confidence=Confidence.HIGH.value if d.get("matcher-status") else Confidence.MEDIUM.value,
                verification=Verification.LIKELY.value, description=info.get("description", ""),
                remediation=info.get("remediation", ""), cwe=[str(c) for c in cwe], cve=[str(c).upper() for c in cve],
                cvss=cls.get("cvss-score"), epss=cls.get("epss-score"), rule_id=f"nuclei:{d.get('template-id')}"))
        return out, []


class NucleiKev(Nuclei):
    """The tests for flaws on CISA's 'known exploited' list, run on their own and first, so the most dangerous ones are never lost when the general run (many thousand tests) hits its time limit.
    Tests that change something on the target or run a command there (tag 'intrusive', e.g. uploading a file) run only on a target that the operator marked as disposable and
    approved for writing tests (`writes`); the advanced profile alone is not enough. Tests that can stop a service never run."""
    id, timeout = "nuclei_kev", 1200
    categories = ["cve-detection"]
    writes = False
    only: tuple = ()                                              # limit to some entries (used by the test server)

    def command(self, target, outfile, rps, profile):
        from ..kev import pack
        skip = "dos,fuzz,bruteforce" + ("" if profile == "advanced" and self.writes else ",intrusive")
        return ["nuclei", "-u", target, "-jsonl", "-silent", "-rl", str(max(1, int(rps))), "-c", "10", "-timeout", "10", "-id", ",".join(self.only or pack()["cves"]), "-etags", skip]


class Nmap(Adapter):
    id, kind, timeout, min_profile = "nmap", "domain", 600, "active_safe"
    SCRIPTS = "banner,ssl-heartbleed,smb-vuln-ms17-010,smb-os-discovery"               # nmap's own read-only checks for two flaws on CISA's list, and the greeting of each service
    ports = ""                                                      # limit to some ports (used by the test server)
    categories = ["network-ports"]
    RISKY = {21: "FTP", 23: "Telnet", 25: "SMTP", 111: "RPC", 135: "MSRPC", 139: "NetBIOS", 445: "SMB",
             1433: "MSSQL", 1521: "Oracle", 2375: "Docker API (unauthenticated)", 3306: "MySQL", 3389: "RDP",
             5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached",
             27017: "MongoDB", 5984: "CouchDB", 2049: "NFS"}

    def command(self, target, outfile, rps, profile):
        return ["nmap", "-sV", *(["-p", self.ports] if self.ports else ["--top-ports", "1000"]),
                *(["--script", self.SCRIPTS] if profile == "advanced" else []), "-T3", "--max-rate", str(max(10, int(rps * 20))),
                "-oX", outfile, "-Pn", target]

    def parse(self, raw, target, file_text):
        findings, assets = [], []
        if not file_text.strip():
            return findings, assets
        root = ET.fromstring(file_text)
        for h in root.findall("host"):
            addr = (h.find("address").get("addr") if h.find("address") is not None else target)
            for s in h.findall("ports/port/script") + h.findall("hostscript/script"):
                txt = s.get("output", "")
                ids = list(dict.fromkeys(re.findall(r"CVE-\d{4}-\d{4,7}", txt)))
                if re.search(r"State: (?:LIKELY )?VULNERABLE", txt) and ids:
                    findings.append(Finding(title=f"Known exploited flaw confirmed on the network service ({ids[0]})", category="known-vulnerability", severity="critical", asset=target, url=addr, source="nmap", rule_id=f"nmap:{s.get('id')}",
                                            cve=ids, evidence=f"nmap's read-only check '{s.get('id')}' answers: VULNERABLE", confidence="high", verification=Verification.CONFIRMED.value, cwe=["CWE-1395"],
                                            impact="This flaw is on CISA's list: attackers use it.", remediation="\n".join(kev.advice(c) for c in ids if c in kev.pack()["cves"]) or "Install the maker's update for this service."))
            for s in h.findall("hostscript/script"):
                smb = re.search(r"Samba \d+(?:\.\d+)+", s.get("output", "")) if s.get("id") == "smb-os-discovery" else None
                if smb:
                    assets.append({"type": "port", "value": f"{addr}:445/tcp", "service": "smb", "version": smb.group(0)})
            for p in h.findall("ports/port"):
                st = p.find("state")
                if st is None or st.get("state") != "open":
                    continue
                port = int(p.get("portid"))
                svc = p.find("service")
                name = svc.get("name", "") if svc is not None else ""
                ver = " ".join(filter(None, [svc.get("product"), svc.get("version"), svc.get("extrainfo")])) if svc is not None else ""
                ver = (ver + " " + " ".join(s.get("output", "")[:120] for s in p.findall("script") if s.get("id") == "banner")).strip()
                amq = next((m for s in p.findall("script") for m in [re.search(r"ProviderVersion\W+(\d+(?:\.\d+)+)", s.get("output", ""))] if m), None)
                if amq and "ActiveMQ" in ver:                        # its greeting carries the number, nmap only shows the name
                    ver = f"ActiveMQ OpenWire transport {amq.group(1)}"
                mq = rocketmq_version(addr, port) if port in (10909, 10911) and p.get("protocol") == "tcp" else ""        # nmap does not know this service
                if mq:
                    name, ver = "rocketmq", f"RocketMQ broker {mq}"
                assets.append({"type": "port", "value": f"{addr}:{port}/{p.get('protocol')}", "service": name, "version": ver})
                if port in self.RISKY:
                    findings.append(Finding(
                        title=f"Exposed {self.RISKY[port]} service on port {port}", category="exposed-service",
                        severity="high" if port in (23, 2375, 6379, 9200, 11211, 27017, 3389, 445, 5984) else "medium",
                        asset=target, url=f"{addr}:{port}", source="nmap", rule_id=f"nmap:exposed-{port}",
                        evidence=f"port {port}/{p.get('protocol')} open: {name} {ver}".strip(),
                        confidence="high", verification=Verification.CONFIRMED.value,
                        impact="Service reachable from the internet; databases/admin protocols should not be public.",
                        remediation="Restrict with firewall/security-group to required source IPs or place behind VPN.",
                        cwe=["CWE-284"]))
        return findings, assets


class Semgrep(Adapter):
    id, kind, timeout, min_profile = "semgrep", "repo", 900, "passive"
    ok_codes = (0, 1)
    categories = ["sast"]

    def command(self, target, outfile, rps, profile):
        return ["semgrep", "scan", "--config", "p/owasp-top-ten", "--config", "p/security-audit", "--json",
                "--quiet", "--metrics", "off", target]

    def parse(self, raw, target, file_text):
        data = json.loads(raw[raw.index("{"):]) if "{" in raw else {}
        out = []
        for r in data.get("results", []):
            x = r.get("extra", {})
            meta = x.get("metadata", {})
            cwe = meta.get("cwe", [])
            cwe = [cwe] if isinstance(cwe, str) else list(cwe)
            out.append(Finding(
                title=r["check_id"].split(".")[-1].replace("-", " ").capitalize(), category="sast",
                severity=SEV.get(str(x.get("severity", "INFO")).lower(), "info"),
                asset=target, url=f"{r['path']}:{r['start']['line']}", source="semgrep",
                evidence=x.get("lines", "")[:500], description=x.get("message", ""),
                confidence=str(meta.get("confidence", "medium")).lower() if str(meta.get("confidence", "medium")).lower() in ("high", "medium", "low") else "medium",
                verification=Verification.NEEDS_MANUAL.value, cwe=[c.split(":")[0] for c in cwe],
                rule_id=f"semgrep:{r['check_id']}"))
        return out, []


class Gitleaks(Adapter):
    id, kind, timeout = "gitleaks", "repo", 300
    ok_codes = (0, 1)
    categories = ["secrets"]

    def command(self, target, outfile, rps, profile):
        return ["gitleaks", "detect", "--source", target, "--report-format", "json", "--report-path", outfile,
                "--no-banner", "--redact"]

    def parse(self, raw, target, file_text):
        out = []
        for d in (json.loads(file_text) if file_text.strip() else []):
            out.append(Finding(
                title=f"Hard-coded secret: {d.get('Description', d.get('RuleID'))}", category="secrets-exposure",
                severity="high", asset=target, url=f"{d.get('File')}:{d.get('StartLine')}", source="gitleaks",
                evidence=f"rule={d.get('RuleID')} commit={str(d.get('Commit', ''))[:10]} (value redacted)",
                confidence="medium", verification=Verification.LIKELY.value,
                impact="Anyone with repo access (or history) can use the credential.",
                remediation="Revoke/rotate the credential, remove from history, move to a secrets manager.",
                cwe=["CWE-798"], rule_id=f"gitleaks:{d.get('RuleID')}"))
        return out, []


class Trivy(Adapter):
    id, kind, timeout = "trivy", "repo", 600
    categories = ["dependencies", "iac", "secrets"]

    def command(self, target, outfile, rps, profile):
        return ["trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln,secret,misconfig",
                "--output", outfile, target]

    def parse(self, raw, target, file_text):
        out = []
        data = json.loads(file_text) if file_text.strip() else {}
        for res in data.get("Results", []):
            for v in res.get("Vulnerabilities") or []:
                cv = None
                for src in (v.get("CVSS") or {}).values():
                    cv = src.get("V3Score") or cv
                out.append(Finding(
                    title=f"{v.get('PkgName')} {v.get('InstalledVersion')}: {v.get('VulnerabilityID')}",
                    category="vulnerable-dependency", severity=SEV.get(str(v.get("Severity", "")).lower(), "info"),
                    asset=target, url=res.get("Target", ""), source="trivy", description=v.get("Title", ""),
                    evidence=f"installed={v.get('InstalledVersion')} fixed={v.get('FixedVersion', 'n/a')}",
                    cve=[v["VulnerabilityID"]] if str(v.get("VulnerabilityID", "")).startswith("CVE") else [],
                    cwe=v.get("CweIDs") or [], cvss=cv, confidence="high", verification=Verification.LIKELY.value,
                    remediation=f"Upgrade {v.get('PkgName')} to {v.get('FixedVersion')}" if v.get("FixedVersion") else "No fixed version published; assess exposure/mitigate.",
                    rule_id=f"trivy:{v.get('VulnerabilityID')}:{v.get('PkgName')}"))
            for s in res.get("Secrets") or []:
                out.append(Finding(title=f"Secret in file: {s.get('Title')}", category="secrets-exposure", severity=SEV.get(str(s.get("Severity", "high")).lower(), "high"),
                                   asset=target, url=f"{res.get('Target')}:{s.get('StartLine')}", source="trivy", cwe=["CWE-798"],
                                   evidence="(value redacted)", rule_id=f"trivy:secret:{s.get('RuleID')}", confidence="medium",
                                   verification=Verification.LIKELY.value))
            for m in res.get("Misconfigurations") or []:
                if m.get("Status") == "FAIL":
                    out.append(Finding(title=m.get("Title", "IaC misconfiguration"), category="iac-misconfiguration",
                                       severity=SEV.get(str(m.get("Severity", "")).lower(), "info"), asset=target,
                                       url=res.get("Target", ""), source="trivy", description=m.get("Description", ""),
                                       remediation=m.get("Resolution", ""), rule_id=f"trivy:{m.get('ID')}",
                                       confidence="high", verification=Verification.LIKELY.value))
        return out, []


class TestSSL(Adapter):
    __test__ = False
    id, kind, timeout, min_profile = "testssl", "url", 600, "active_safe"
    ok_codes = (0, 1, 2, 4, 8, 16, 32, 64, 128)
    categories = ["tls-ciphers"]

    def command(self, target, outfile, rps, profile):
        return ["testssl.sh", "--quiet", "--warnings", "off", "--jsonfile", outfile, target]

    def parse(self, raw, target, file_text):
        out = []
        for d in (json.loads(file_text) if file_text.strip() else []):
            sev = str(d.get("severity", "")).lower()
            if sev in ("ok", "info", ""):
                continue
            out.append(Finding(title=f"TLS: {d.get('id')}", category="tls", severity=SEV.get(sev, "info"), asset=_host(target),
                               url=target, source="testssl", evidence=str(d.get("finding", ""))[:400],
                               cve=[d["cve"]] if d.get("cve") else [], rule_id=f"testssl:{d.get('id')}",
                               confidence="high", verification=Verification.CONFIRMED.value,
                               remediation="Disable legacy protocols/ciphers; enable TLS1.2+/1.3 with modern cipher suites."))
        return out, []


class ZAP(Adapter):
    id, kind, timeout, min_profile = "zap", "url", 1800, "active_safe"
    ok_codes = (0, 1, 2)       # baseline: 1=FAIL 2=WARN
    categories = ["web-dast", "xss", "injection", "session"]
    out_mount = "/zap/wrk"           # the ZAP image writes reports to /zap/wrk
    out_name = "zap-report.json"
    keep_binary_in_docker = True     # image has no ENTRYPOINT: the command must name zap-baseline.py

    auth_headers: dict = {}          # set by the pipeline for a signed-in scan: {"Cookie": "...", "Authorization": "..."} - memory only
    active = False                   # True: zap-full-scan (attacks forms/parameters) - only with explicit approval

    # never let ZAP's spider press these (it would log itself out or change data)
    EXCLUDE = r".*(log-?out|sign-?out|signoff|logoff|delete|remove|destroy|unsubscribe|deactivate|cancel|revoke|purge|wipe|uninstall|reset|checkout|add-?to-?cart|/pay).*"

    @classmethod
    def zap_options(cls, headers: dict) -> str:
        """ZAP 'replacer' rules add the session to every request; 'globalexcludeurl' keeps it away from logout/delete links."""
        o = []
        for i, (k, v) in enumerate(headers.items()):
            v = v.replace("; ", ";")
            o += [f"-config replacer.full_list({i}).description=aegis{i}", f"-config replacer.full_list({i}).enabled=true",
                  f"-config replacer.full_list({i}).matchtype=REQ_HEADER", f"-config replacer.full_list({i}).matchstr={k}",
                  f"-config replacer.full_list({i}).regex=false", f"-config replacer.full_list({i}).replacement={v}"]
        o += [f"-config globalexcludeurl.url_list.url(0).regex={cls.EXCLUDE}", "-config globalexcludeurl.url_list.url(0).enabled=true"]
        return " ".join(o)

    def command(self, target, outfile, rps, profile):
        rep = os.path.basename(outfile) if outfile.startswith("/zap/wrk") else outfile
        script = "zap-full-scan.py" if self.active else "zap-baseline.py"
        cmd = [script, "-t", target, "-J", rep, "-I", "-m", "10" if self.active else "5"]
        if self.active:
            cmd += ["-T", "30"]
        cmd += ["-z", self.zap_options(self.auth_headers)]
        return cmd

    def parse(self, raw, target, file_text):
        out = []
        risk = {"3": "high", "2": "medium", "1": "low", "0": "info"}
        conf = {"4": "high", "3": "high", "2": "medium", "1": "low", "0": "low"}
        if file_text.strip().startswith("{"):
            data = json.loads(file_text)
            for site in data.get("site", []):
                for a in site.get("alerts", []):
                    inst = a.get("instances", [{}])
                    out.append(Finding(
                        title=a.get("name", "ZAP alert"), category="web-vulnerability", severity=risk.get(str(a.get("riskcode")), "info"),
                        asset=_host(target), url=(inst[0].get("uri") if inst else target) or target, source="zap",
                        evidence=(inst[0].get("evidence", "") if inst else "")[:400], description=a.get("desc", "")[:800],
                        remediation=a.get("solution", "")[:800], cwe=[f"CWE-{a['cweid']}"] if a.get("cweid") not in (None, "", "-1") else [],
                        confidence=conf.get(str(a.get("confidence")), "medium"), verification=Verification.NEEDS_MANUAL.value,
                        rule_id=f"zap:{a.get('pluginid')}"))
            return out, []
        # Fallback: the JSON report was not produced. Never drop alerts silently: parse the console summary.
        cur = None
        for line in raw.splitlines():
            m = re.match(r"^(WARN|FAIL)-NEW: (.+?) \[(\d+)\] x (\d+)", line)
            if m:
                cur = Finding(title=m.group(2), category="web-vulnerability", severity="medium" if m.group(1) == "FAIL" else "low",
                              asset=_host(target), url=target, source="zap", rule_id=f"zap:{m.group(3)}", confidence="low",
                              verification=Verification.NEEDS_MANUAL.value,
                              description="Parsed from ZAP console output because the JSON report was missing; severity is approximate.")
                out.append(cur)
            elif cur is not None and line.startswith("\thttp"):
                if cur.url == target:
                    cur.url = line.strip().split(" ")[0]
        if not out and "PASS:" not in raw and "FAIL-NEW" not in raw:
            raise RuntimeError("ZAP produced neither a report file nor a recognisable console summary")
        return out, []


def _url_lines(text: str):
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(("http://", "https://")) and len(line) < 2000 and " " not in line:
            yield line


class Katana(Adapter):
    """ProjectDiscovery's crawler: complements the built-in crawler by reading JavaScript files for endpoints.
    GET only (no form filling), exact host only, depth/time bounded, never follows logout/delete/pay-style links."""
    id, kind, timeout, min_profile = "katana", "url", 420, "active_safe"
    categories = ["recon-crawl"]

    def command(self, target, outfile, rps, profile):
        return ["katana", "-u", target, "-d", "3", "-jc", "-jsonl", "-silent", "-fs", "fqdn", "-rl", str(max(1, int(rps))), "-c", "5",
                "-ct", "300", "-timeout", "10", "-cos", r"(?i)(log ?out|sign ?out|delete|remove|cancel|checkout|payment|/pay\b|/(api|rest)/.*/?(add|edit|update|save|reset|change|create|insert|upload|import|clear|set|new|manage|send|mark|borrow|return|report)[^/]*$)",
                "-ef", "png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,css,mp4,mp3,pdf"]

    def parse(self, raw, target, file_text):
        host, seen, assets = _host(target), set(), []
        for d in _jsonl(raw):
            req = d.get("request") or {}
            u = req.get("endpoint") or ""
            if not u.startswith(("http://", "https://")) or _host(u) != host or u in seen:
                continue
            seen.add(u)
            if len(assets) < 2000:
                assets.append({"type": "endpoint", "value": u, "source": "katana", "via": req.get("tag", "")})
        return [], assets


class _History(Adapter):
    """Old URLs from public web archives. Sends NOTHING to the target. AEGIS later checks which interesting ones still answer."""
    kind, min_profile = "domain", "passive"
    categories = ["recon-urls"]

    def parse(self, raw, target, file_text):
        host, seen, assets = target, set(), []
        for u in _url_lines(raw + "\n" + file_text):
            if _host(u) != host or u in seen:
                continue
            seen.add(u)
            if len(assets) < 20000:
                assets.append({"type": "historic_url", "value": u, "source": self.id})
        return [], assets


class Gau(_History):
    id, timeout = "gau", 240

    def command(self, target, outfile, rps, profile):
        return ["gau", "--threads", "2", "--timeout", "30", "--providers", "wayback,commoncrawl,otx,urlscan", target]


class Waybackurls(_History):
    id, timeout = "waybackurls", 240

    def command(self, target, outfile, rps, profile):
        return ["waybackurls", "-no-subs", target]


ADAPTERS = {c.id: c for c in (Subfinder, HttpxPD, NucleiKev, Nuclei, Nmap, Semgrep, Gitleaks, Trivy, TestSSL, ZAP, Katana, Gau, Waybackurls)}
