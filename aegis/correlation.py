"""Finding correlation: cross-tool de-duplication, root-cause grouping, suppression,
attack-path chaining and scan-to-scan comparison.

Rule: findings are merged only when they describe the SAME weakness on the SAME
asset/location (canonical key). Same category alone never merges anything.
"""
from __future__ import annotations

import fnmatch
import re
from collections import defaultdict

from .models import Finding, SEVERITY_ORDER, Verification

VER_RANK = {"confirmed": 4, "likely": 3, "needs_manual": 2, "informational": 1, "false_positive": 0}

# title regex (other tools) -> canonical rule key used by AEGIS web module
EQUIV = [
    (r"strict[- ]transport|hsts", "hdr:strict-transport-security:missing"),
    (r"content security policy.*(not set|missing|header)|missing.*content-security-policy|csp.*(not set|missing)", "hdr:content-security-policy:missing"),
    (r"x-content-type-options", "hdr:x-content-type-options:missing"),
    (r"anti-clickjacking|x-frame-options|clickjacking", "hdr:clickjacking:missing"),
    (r"referrer-policy", "hdr:referrer-policy:missing"),
    (r"permissions-policy|feature-policy", "hdr:permissions-policy:missing"),
    (r"\.env", "exposed:/.env"),
    (r"\.git/(config|head)|git (repository|config) (exposed|disclosure)", "exposed:/.git/config"),
    (r"phpinfo", "exposed:/phpinfo.php"),
    (r"directory (listing|browsing)|index of", "dirlist"),
]

ROOT = [
    (r"^code:", "Addresses in the site's program without a proper lock"),
    (r"^log:", "Signs of a break-in in the log files"),
    (r"^file:", "Dangerous or suspicious files"),
    (r"^watch:", "Files changed since the last look"),
    (r"^leak:", "What strangers can already find out"),
    (r"^exploit-title:|^vuln:", "Known vulnerabilities in deployed software"),
    (r"^history:live:", "Forgotten or hidden pages and files"),
    (r"^sqlmap:|^xsstrike:", "Application-level vulnerabilities (DAST)"),
    (r"^hdr:", "Missing / weak browser security headers"),
    (r"^cookie:", "Insecure cookie attributes"),
    (r"^tls:|^testssl:", "TLS / HTTPS configuration"),
    (r"^exposed:|^dirlist", "Sensitive files or listings exposed on the web server"),
    (r"^secret:|^gitleaks:|secret", "Secrets committed or shipped to clients"),
    (r"^lib:|^trivy:", "Outdated third-party components"),
    (r"^dns:", "Email authentication / DNS hygiene"),
    (r"^cors:", "CORS misconfiguration"),
    (r"^disc:|^js:sourcemap|^methods:", "Information disclosure / unnecessary features enabled"),
    (r"^nmap:", "Unnecessary network exposure"),
    (r"^html:", "Insecure front-end markup"),
    (r"^semgrep:", "Source-code weaknesses (SAST)"),
]


def canonical_key(f: Finding) -> str:
    if f.rule_id and re.match(r"^(hdr|cookie|tls|exposed|dns|cors|disc|lib|secret|dirlist|methods|html|js|graphql):", f.rule_id):
        return f"{f.rule_id}|{f.asset}|{f.url if f.rule_id.startswith(('exposed', 'lib', 'secret', 'dirlist')) else ''}"
    if f.rule_id and re.match(r"^(code|log|file|watch|leak|exploit-title):", f.rule_id):      # their titles quote file names and addresses, which must not be read as a kind of flaw
        return f"{f.rule_id}|{f.asset}|{f.url}"
    t = f.title.lower()
    for rx, key in EQUIV:
        if re.search(rx, t):
            loc = f.url if key.startswith(("exposed", "dirlist")) else ""
            return f"{key}|{f.asset}|{loc}"
    if f.cve:
        return f"cve:{sorted(f.cve)[0]}|{f.asset}|{f.url.split('?')[0]}"
    return f"{f.source}:{f.rule_id or f.title}|{f.asset}|{f.url}"


def root_cause_for(f: Finding) -> str:
    key = f.rule_id or ""
    for rx, name in ROOT:
        if re.search(rx, key) or (rx == "secret" and f.category == "secrets-exposure"):
            return name
    if f.category == "vulnerable-dependency":
        return "Outdated third-party components"
    if f.category == "known-vulnerability":
        return "Known vulnerabilities in deployed software"
    if f.category == "web-vulnerability":
        return "Application-level vulnerabilities (DAST)"
    return f"Other: {f.category}"


def deduplicate(findings: list[Finding]) -> list[Finding]:
    groups: dict[str, Finding] = {}
    for f in findings:
        k = canonical_key(f)
        if k not in groups:
            groups[k] = f
            f.id = f.fingerprint() if not f.rule_id else __import__("hashlib").sha1(k.encode(), usedforsecurity=False).hexdigest()[:16]
            continue
        g = groups[k]
        for s in f.sources:
            if s not in g.sources:
                g.sources.append(s)
        if f.evidence and f.evidence not in g.evidence:
            g.evidence += f"\n--- [{f.source}] ---\n{f.evidence}"
        if SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[g.severity]:
            g.severity = f.severity
        if VER_RANK[f.verification] > VER_RANK[g.verification]:
            g.verification = f.verification
        g.cve = sorted(set(g.cve) | set(f.cve)); g.cwe = sorted(set(g.cwe) | set(f.cwe))
        g.cvss = g.cvss or f.cvss; g.epss = g.epss or f.epss
        g.remediation = g.remediation or f.remediation
        g.impact = g.impact or f.impact
        g.description = g.description or f.description
    out = list(groups.values())
    for g in out:
        if len(g.sources) >= 2 and g.confidence != "high":
            g.confidence = "high" if len(g.sources) >= 3 else "medium"
        g.root_cause = root_cause_for(g)
        if g.severity == "info" and g.verification not in ("false_positive",):
            g.verification = Verification.INFORMATIONAL.value
    return out


def apply_suppressions(findings: list[Finding], rules: list[dict]) -> list[Finding]:
    """rules: [{rule_id: 'glob', url: 'glob', reason: '...'}] -> marks as false_positive (kept, never deleted)."""
    for f in findings:
        for r in rules or []:
            if fnmatch.fnmatch(f.rule_id or f.title, r.get("rule_id", "*")) and fnmatch.fnmatch(f.url or "", r.get("url", "*")):
                f.verification = Verification.FALSE_POSITIVE.value
                f.description = (f.description + f"\n[Suppressed: {r.get('reason', 'no reason given')}]").strip()
    return findings


# ----------------------------------------------------------------- attack paths
def attack_paths(findings: list[Finding]) -> list[dict]:
    live = [f for f in findings if f.verification != "false_positive"]
    def has(*prefixes):
        return [f for f in live if any((f.rule_id or "").startswith(p) or p in f.title.lower() for p in prefixes)]
    paths = []
    def add(name, narrative, members, sev):
        ids = [m.id for grp in members for m in grp]
        if all(members):
            paths.append({"name": name, "narrative": narrative, "severity": sev, "finding_ids": ids})
    add("Source/credential disclosure to backend compromise",
        "Exposed repository/config files reveal credentials or code; with database/admin services reachable this allows direct data access.",
        [has("exposed:/.git", "exposed:/.env", "exposed:/wp-config", "exposed:/backup.sql", "secret:"), has("nmap:exposed-", "exposed:/phpmyadmin", "exposed:/adminer")], "critical")
    add("Session hijack via transport/cookie weaknesses",
        "Site lacks HTTPS enforcement and session cookies lack Secure/HttpOnly, allowing interception or script theft of sessions.",
        [has("tls:no-https", "tls:no-redirect", "hdr:strict-transport-security"), has("cookie:")], "high")
    add("Cross-origin data theft",
        "Reflective CORS combined with cookies lacking SameSite lets a malicious site read authenticated responses.",
        [has("cors:reflect", "cors:wildcard"), has("cookie:")], "high")
    add("Script injection becomes session theft",
        "XSS-class findings combined with no CSP and non-HttpOnly cookies enable account takeover.",
        [[f for f in live if "cross site scripting" in f.title.lower() or "xss" in f.title.lower()], has("hdr:content-security-policy"), has("cookie:")], "high")
    add("Known-vulnerable front-end library without CSP",
        "Outdated JS libraries with known XSS issues are not mitigated by a CSP.",
        [has("lib:"), has("hdr:content-security-policy")], "medium")
    add("Email spoofing / phishing from the client's domain",
        "Missing SPF/DMARC allows spoofed mail that appears to come from the client.",
        [has("dns:spf-missing", "dns:dmarc-missing", "dns:spf-permissive")], "medium")
    # chains made of tests that prove something themselves
    guess = has("auth:accepts-leaked-password", "credentials:dump")
    add("Stolen passwords open accounts",
        "Leaked or common passwords are in use here (accepted at sign-up, or a list lies open) and nothing slows down repeated attempts, so an attacker can try them all.",
        [guess, has("ratelimit:login", "ratelimit:none-burst")], "high")
    add("A believable phishing link on the real domain",
        "A link that starts with the real address can forward people anywhere (open redirect), and e-mail in the organisation's name is not checked: together they make a very convincing trap.",
        [has("probe:redirect"), has("dns:spf-missing", "dns:dmarc-missing", "dns:dmarc-none", "dns:spf-permissive")], "high")
    add("From reading a file to signing in as anybody",
        "Files on the server can be read, and logins are protected by a secret that is guessable or stored in such a file. Whoever knows it can write a login token for any user.",
        [has("probe:traversal", "exposed:/.env", "probe:xxe"), has("jwt:weak-secret", "session:default-key", "jwt:none-accepted", "access:jwt")], "critical")
    add("Any user can walk through everybody's records",
        "Records open for other accounts and their numbers can be counted up, so one ordinary account is enough to copy or destroy all of them.",
        [has("access:bola", "access:write-bola", "access:delete-bola", "auth:cross"), has("ratelimit:none-burst", "ratelimit:login", "auth:accepts-leaked-password", "access:mass-assignment")], "critical")
    add("From the website into the internal network",
        "The server fetches addresses that a visitor chooses, and it also shows internal services or settings: a visitor can use it as a door to systems that are not on the internet.",
        [has("ssrf:"), has("api:sensitive", "exposed:/actuator", "nmap:exposed-", "access:api-anon")], "critical")
    add("One saved text takes over an administrator",
        "A text saved by an ordinary user runs as a script for whoever opens the page, and the session cookie or a missing form protection lets that script act as that person.",
        [has("probe:stored"), has("cookie:", "access:csrf", "hdr:content-security-policy")], "critical")
    return paths


# ------------------------------------------------------------ historical diff
def diff_scans(old: list[dict], new: list[dict]) -> dict:
    o = {f["id"]: f for f in old if f["verification"] != "false_positive"}
    n = {f["id"]: f for f in new if f["verification"] != "false_positive"}
    return {
        "new": [n[k] for k in n.keys() - o.keys()],
        "fixed": [o[k] for k in o.keys() - n.keys()],
        "persistent": [n[k] for k in n.keys() & o.keys()],
        "regressions": [n[k] for k in n.keys() - o.keys() if SEVERITY_ORDER[n[k]["severity"]] >= 2],
    }
