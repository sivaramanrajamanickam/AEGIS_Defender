"""Living capability / coverage matrix.

For every security capability: which checks/tools cover it, whether they actually
executed, and what could NOT be assessed (and what is needed). 'No findings' is only
meaningful where status == tested.
"""
from __future__ import annotations

# id, name, covered_by (web-check ids "web:x" or tool ids), needs, implemented_note
CAPABILITIES = [
    ("headers", "Security headers (HSTS, CSP, XFO, nosniff, Referrer/Permissions-Policy)", ["web:headers"], "", ""),
    ("cookies", "Cookie flags (Secure/HttpOnly/SameSite)", ["web:cookies"], "", "Only cookies set on the home page; post-login cookies need test accounts"),
    ("https", "HTTPS enforcement & redirect", ["web:https-redirect"], "", ""),
    ("tls", "TLS certificate & protocol versions", ["web:tls-cert", "testssl"], "", "Cipher-suite depth requires testssl.sh"),
    ("cors", "CORS policy", ["web:cors"], "profile active_safe", "Home page only; per-API-route CORS needs endpoint list"),
    ("exposed-files", "Exposed sensitive files / VCS / backups / debug pages", ["web:exposed-files", "nuclei"], "profile active_safe", "Signature list only; no brute-force wordlists by design"),
    ("dir-listing", "Directory listing", ["web:directory-listing"], "profile active_safe", ""),
    ("disclosure", "Version & information disclosure", ["web:disclosure"], "", ""),
    ("frontend", "HTML/forms/mixed content/SRI", ["web:html"], "", "Static HTML only; JS-rendered DOM not analysed (no headless browser yet)"),
    ("js-secrets", "Secrets, source maps, outdated libraries in JS", ["web:js"], "", "Top 25 scripts; heuristic signatures"),
    ("dns-email", "SPF / DMARC / CAA", ["web:dns-email"], "", "DKIM selectors cannot be enumerated"),
    ("http-methods", "Dangerous HTTP methods", ["web:http-methods"], "profile active_safe", ""),
    ("api", "GraphQL introspection / API schema exposure", ["web:graphql"], "profile active_safe", "REST authz & BOLA need Schemathesis/test accounts (not integrated)"),
    ("known-cves", "Known CVEs & misconfigurations (templates)", ["nuclei"], "nuclei + profile active_safe", ""),
    ("dast", "Web DAST (XSS/injection/session)", ["zap"], "ZAP via Docker + profile active_safe", "Baseline is passive+spider; active scanning needs profile advanced"),
    ("ports", "Network ports & service exposure", ["nmap"], "nmap + profile active_safe", ""),
    ("subdomains", "Subdomain discovery", ["subfinder"], "subfinder", "Passive sources only"),
    ("fingerprint", "Technology fingerprinting", ["httpx_pd", "web:headers"], "", ""),
    ("sast", "Source-code analysis (SAST)", ["semgrep"], "source repository path", ""),
    ("repo-secrets", "Secrets in repository history", ["gitleaks"], "source repository path", ""),
    ("deps", "Dependency vulnerabilities / IaC", ["trivy"], "source repository path", ""),
    ("authz", "Authentication, authorisation & role-permission matrix", [], "authorised test accounts per role", "NOT IMPLEMENTED yet - manual testing required"),
    ("logic", "Business-logic flaws", [], "human tester", "Cannot be automated reliably - manual"),
    ("ratelimit", "Rate limiting / brute-force protection", [], "profile advanced + test account", "NOT IMPLEMENTED yet"),
    ("insider", "Insider threat / admin activity / persistence", [], "Wazuh/osquery agent or log access", "NOT IMPLEMENTED yet (needs host access)"),
    ("malware", "Malware & file integrity", [], "host access (ClamAV/YARA/AIDE)", "NOT IMPLEMENTED yet (needs host access)"),
    ("cloud", "Cloud / container configuration", [], "cloud credentials (read-only) / cluster access", "NOT IMPLEMENTED yet"),
]


def compute(checks: list[dict], tool_results: list[dict]) -> dict:
    """checks: [{id, status, detail}] from web audit; tool_results: [{tool,status,detail}]."""
    done = {f"web:{c['id']}": c for c in checks}
    for t in tool_results:
        done[t["tool"]] = t
    rows = []
    for cid, name, by, needs, note in CAPABILITIES:
        if not by:
            rows.append({"id": cid, "name": name, "status": "not_assessed", "covered_by": [], "needs": needs, "note": note,
                         "detail": "No automated coverage in AEGIS for this capability."})
            continue
        ran = [b for b in by if done.get(b, {}).get("status") in ("executed", "ok")]
        problems = [f"{b}: {done[b].get('status')} {done[b].get('detail', '')}".strip() for b in by if b in done and done[b].get("status") not in ("executed", "ok")]
        absent = [b for b in by if b not in done]
        # first entry is the primary check: if it ran the area is 'tested'; extra tools only deepen it.
        status = "tested" if by[0] in ran else ("partial" if ran else "not_run")
        rows.append({"id": cid, "name": name, "status": status, "covered_by": by, "ran": ran, "needs": needs, "note": note,
                     "detail": "; ".join(problems + [f"{b}: not scheduled" for b in absent]) or "ok"})
    tested = sum(r["status"] == "tested" for r in rows)
    return {"rows": rows, "tested": tested, "total": len(rows),
            "summary": f"{tested}/{len(rows)} capability areas fully tested; "
                       f"{sum(r['status'] == 'partial' for r in rows)} partial; "
                       f"{sum(r['status'] in ('not_run', 'not_assessed') for r in rows)} not assessed. "
                       "A clean result in an area that was not tested says nothing about its security."}
