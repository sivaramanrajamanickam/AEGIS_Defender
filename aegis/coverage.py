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
    ("stack-cves", "Known CVEs for detected server software versions (Apache, nginx, PHP, WordPress, IIS...)", ["aegis-vulns"], "version visible in headers/page + internet (NVD)", "Only versions the server reveals; hidden versions cannot be matched"),
    ("known-cves", "Known CVEs & misconfigurations (templates)", ["nuclei"], "nuclei + profile active_safe", ""),
    ("dast", "Web DAST (XSS/injection/session)", ["zap"], "ZAP via Docker + profile active_safe", "Baseline is passive+spider; active scanning needs profile advanced"),
    ("ports", "Network ports & service exposure", ["nmap"], "nmap + profile active_safe", ""),
    ("subdomains", "Subdomain discovery", ["subfinder", "aegis-leaks"], "subfinder", "Passive sources only"),
    ("public-leaks", "What strangers already know: certificate logs, Shodan's stored entry, archived documents", ["aegis-leaks"], "internet; no traffic to the site", "Search engines, public program code and leaked e-mail lists must be searched by hand; AEGIS gives the links"),
    ("hidden-pages", "Hidden pages and folders found by trying common names", ["gobuster"], "optional: gobuster + --with gobuster, profile active_safe", "A short list of about 270 names; a page with an unusual name stays unseen"),
    ("fingerprint", "Technology fingerprinting", ["httpx_pd", "web:headers"], "", ""),
    ("sast", "Source-code analysis (SAST)", ["semgrep"], "source repository path", ""),
    ("repo-secrets", "Secrets in repository history", ["gitleaks"], "source repository path", ""),
    ("deps", "Dependency vulnerabilities / IaC", ["trivy"], "source repository path", ""),
    ("crawl", "Site crawl: pages, forms, scripts, parameters (all in-scope hosts)", ["web:crawl", "katana"], "profile active_safe", "GET-only, bounded by page/depth/time limits shown in the scan; JavaScript-rendered links and pages behind forms are not discovered"),
    ("authz", "Signed-in testing: login, session handling, access control between accounts/roles", ["web:authenticated"], "client-supplied test accounts (two or more roles for access-control comparison)", "Compares what each account can fetch; forms are never submitted; business-logic and data-changing abuse still need a human. Manual visible-window login is UNTESTED LIVE (only simulated in tests) - confirm with a throw-away staging account first"),
    ("bola", "Object-level access (BOLA/IDOR): neighbouring ids, API calls by another role, API without login, token weaknesses", ["web:authenticated"], "client-supplied test account(s); two roles for cross-role API comparison; unsigned-token test needs profile advanced", "GET only. Candidates are needs_manual: AEGIS cannot know who is meant to see which record. State-changing authorisation (POST/PUT/PATCH/DELETE), mass assignment and business logic are NOT tested"),
    ("write-authz", "Write/delete access control with ground truth (identity matrix on seeded disposable records), mass assignment, CSRF, account enumeration, SSRF call-back", ["web:authenticated"], "two or more test accounts + a manifest + profile advanced + write-test approval; records must be disposable", "Only the records and requests named in the manifest are touched; each change is verified by the owner and restored. Anything not in the manifest is NOT tested"),
    ("runtime-xss", "Cross-site scripting proven by running a marker payload in a real browser (reflected + DOM-based)", ["web:runtime-xss"], "profile advanced + JavaScript crawl + a browser installed", "GET only, fragment and query parameters of crawled pages; stored XSS and XSS behind forms are NOT tested"),
    ("injection", "Input handling probes: reflected input, SQL error, open redirect", ["web:param-probes"], "profile advanced (explicit approval)", "GET parameters only, one harmless value each; stored and blind injection, forms and uploads are tested only with write-test approval on a disposable target"),
    ("url-history", "Old / forgotten URLs from web archives, checked for ones that still answer", ["gau", "waybackurls", "aegis-history"], "gau or waybackurls + internet; no traffic to the site until the live check", "Only URLs the public archives ever saw; the live check covers the most interesting 40"),
    ("multi-step", "Several steps and several people: a record made by one account is read, changed and deleted by another; steps skipped; prices and amounts changed", ["web:multi-step"], "profile advanced + write-test approval + a target marked disposable; two ordinary accounts for person against person", "Uses the forms the site shows. What a rule of the business should be, only the owner knows: see the next line"),
    ("logic", "Business rules (who may approve what, limits, refunds)", [], "human tester", "Only skipped steps, prices sent by the browser and negative amounts are tested automatically; the rest is manual"),
    ("every-mode", "Every input as the right user and with every option (template injection, XML and YAML, server-side requests, redirects, pages that give away keys)", ["web:every-mode"], "profile advanced + write-test approval + a target marked disposable", "Blind server-side requests are proved only when the target runs on the same machine as AEGIS"),
    ("known-products", "Known programs beside the site (Tomcat, Struts, phpMyAdmin, test mailboxes)", ["web:known-products"], "profile advanced + write-test approval + a target marked disposable", "A few flaws are proved safely; the others are judged by version number"),
    ("credentials", "Stolen and weak passwords: leaked lists on the site, sign-up accepts leaked passwords", ["web:credentials"], "profile active_safe; the sign-up test needs a disposable target", "Real people's passwords are never tried. Use `aegis password-check` for your own list"),
    ("phishing", "Phishing signs on the site's own pages", ["web:malware-page"], "", "For e-mails, links and look-alike names use `aegis phishing-check`; a clean answer is no proof that a message is safe"),
    ("visitor", "What the site does to its visitors: surprise redirects, invisible covers, stolen typing, unasked downloads and permission requests, outside scripts and their reputation", ["web:visitor-view"], "--visitor-view + a browser installed", "A few visits only: bad adverts are shown to some visitors, so 'nothing seen' is no proof. A hacked router or DNS on the visitor's own side cannot be seen"),
    ("services", "WebSockets, AI and MCP endpoints, Firebase, gRPC, webhooks, login-provider settings, old TLS flaws", ["web:web-services"], "profile advanced; webhooks and Firebase sign-up need a disposable target", "Firebase at Google's own addresses is tested only when those are in the approved scope"),
    ("shared-cache", "Shared caches: private pages kept for strangers, poisoned pages, errors kept for everybody, request smuggling", ["web:shared-cache", "web:proxy-cache"], "profile advanced; planting tests need a disposable target", ""),
    ("ratelimit", "Rate limiting / brute-force protection", ["web:ratelimit-burst", "web:ratelimit-login"], "profile advanced (explicit approval)", "Home-page burst and login-form throttling with a random non-existent user; no real accounts touched"),
    ("insider", "Insider threat / admin activity / persistence", [], "Wazuh/osquery agent or log access", "NOT IMPLEMENTED yet (needs host access)"),
    ("malware", "Malware indicators in served pages/scripts", ["web:malware-page"], "", "Signature/heuristic only; a clean result does not prove a site is clean. Server-side files: use host audit / aegis malware-scan"),
    ("cloud", "Cloud exposure: public buckets, dangling DNS", ["web:cloud-buckets", "web:dangling-dns"], "profile active_safe", "No credentials needed. Account configuration audit (IAM, logging, encryption) needs Prowler with read-only credentials"),
    ("api-exposure", "Unauthenticated API / data-store / debug endpoint exposure", ["web:api-exposure"], "profile active_safe", "Read-only GETs on a curated path list plus endpoints found by crawling; cannot judge business intent - results are needs_manual unless data is plainly sensitive"),
]


HOST_CAPABILITIES = [
    ("host-config", "Operating-system hardening (firewall, remote access, UAC/sudo, SSH, kernel settings)", ["host:collect"], "", "Reads settings only; does not test whether they work"),
    ("host-patch", "Operating-system patch level & support status", ["host:collect"], "", "Windows: pending updates need -CheckUpdates; Linux: package manager data"),
    ("host-malware", "Malware protection state & threat history", ["host:collect"], "", "Reports AV state/detections; use `aegis malware-scan` or ClamAV for a file scan"),
    ("host-persistence", "Persistence & suspicious startup items", ["host:collect"], "", "Heuristic; needs a human to judge each item"),
    ("host-network", "Listening services / network exposure", ["host:collect"], "", "Local view; confirm from outside with an external scan"),
    ("host-privileged", "Elevated-rights collection (BitLocker, Secure Boot, SMB, root-only files)", ["host:privileged"], "run as Administrator / root", "Skipped items are listed explicitly"),
    ("host-apps", "Known CVEs in installed software", ["host:vulns"], "internet access (NVD / OSV.dev)", "Windows: only ~25 common applications are matched (others not assessed); Linux: all Debian/Ubuntu/Alpine packages via OSV. Name-to-product matching is heuristic"),
    ("host-kev", "Flaws criminals are using right now (CISA known-exploited list, every entry)", ["host:kev"], "Windows PC audit, or `aegis kev-check --inventory`", "By version, Windows build or update date; needs the product and version to be known. Does not prove a flaw can be reached"),
    ("host-behaviour", "Insider threat / live behaviour monitoring", [], "Wazuh/osquery agent over time", "NOT IMPLEMENTED: point-in-time audit only"),
]


def compute(checks: list[dict], tool_results: list[dict], caps=None) -> dict:
    """checks: [{id, status, detail}] from web audit; tool_results: [{tool,status,detail}]."""
    done = {f"web:{c['id']}": c for c in checks}
    done.update({f"host:{c['id']}": c for c in checks})
    for t in tool_results:
        done[t["tool"]] = t
    rows = []
    for cid, name, by, needs, note in (caps or CAPABILITIES):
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
