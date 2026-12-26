# Capability to tool coverage matrix (generated)

## Capabilities

| Capability | Covered by | Needs | Limitation |
|---|---|---|---|
| Security headers (HSTS, CSP, XFO, nosniff, Referrer/Permissions-Policy) | web:headers | - | - |
| Cookie flags (Secure/HttpOnly/SameSite) | web:cookies | - | Only cookies set on the home page; post-login cookies need test accounts |
| HTTPS enforcement & redirect | web:https-redirect | - | - |
| TLS certificate & protocol versions | web:tls-cert, testssl | - | Cipher-suite depth requires testssl.sh |
| CORS policy | web:cors | profile active_safe | Home page only; per-API-route CORS needs endpoint list |
| Exposed sensitive files / VCS / backups / debug pages | web:exposed-files, nuclei | profile active_safe | Signature list only; no brute-force wordlists by design |
| Directory listing | web:directory-listing | profile active_safe | - |
| Version & information disclosure | web:disclosure | - | - |
| HTML/forms/mixed content/SRI | web:html | - | Static HTML only; JS-rendered DOM not analysed (no headless browser yet) |
| Secrets, source maps, outdated libraries in JS | web:js | - | Top 25 scripts; heuristic signatures |
| SPF / DMARC / CAA | web:dns-email | - | DKIM selectors cannot be enumerated |
| Dangerous HTTP methods | web:http-methods | profile active_safe | - |
| GraphQL introspection / API schema exposure | web:graphql | profile active_safe | REST authz & BOLA need Schemathesis/test accounts (not integrated) |
| Known CVEs & misconfigurations (templates) | nuclei | nuclei + profile active_safe | - |
| Web DAST (XSS/injection/session) | zap | ZAP via Docker + profile active_safe | Baseline is passive+spider; active scanning needs profile advanced |
| Network ports & service exposure | nmap | nmap + profile active_safe | - |
| Subdomain discovery | subfinder | subfinder | Passive sources only |
| Technology fingerprinting | httpx_pd, web:headers | - | - |
| Source-code analysis (SAST) | semgrep | source repository path | - |
| Secrets in repository history | gitleaks | source repository path | - |
| Dependency vulnerabilities / IaC | trivy | source repository path | - |
| Authentication, authorisation & role-permission matrix | **none (gap)** | authorised test accounts per role | NOT IMPLEMENTED yet - manual testing required |
| Business-logic flaws | **none (gap)** | human tester | Cannot be automated reliably - manual |
| Rate limiting / brute-force protection | **none (gap)** | profile advanced + test account | NOT IMPLEMENTED yet |
| Insider threat / admin activity / persistence | **none (gap)** | Wazuh/osquery agent or log access | NOT IMPLEMENTED yet (needs host access) |
| Malware & file integrity | `aegis file-check`, `aegis watch-files`, `aegis malware-scan`, ClamAV if installed | access to the files | Signs, known fingerprints and changes since the last look; no reverse engineering |
| Signs of a break-in | `aegis log-check` | the web server's log files | Apache, Nginx, IIS, JSON, SSH |
| Unlocked addresses in the source code | `aegis code-check` | the source code | Next.js, Express, Flask, FastAPI, plain PHP |
| Cloud / container configuration | **none (gap)** | cloud credentials (read-only) / cluster access | NOT IMPLEMENTED yet |

## Tool inventory: licence, cost, integration

| Tool | Licence | Cost | Integrated | Alternative / note |
|---|---|---|---|---|
| Subfinder | MIT | free | yes |  Passive subdomain enumeration |
| httpx (ProjectDiscovery) | MIT | free | yes |  Binary may be named httpx-toolkit on Debian/Kali to avoid clash with the Python httpx CLI |
| Katana | MIT | free | no |   |
| OWASP Amass | Apache-2.0 | free | no |  Heavy; run on a remote worker |
| gau | MIT | free | no |   |
| waybackurls | MIT | free | no |   |
| WhatWeb | GPL-2.0 | free | no |  Overlaps httpx -tech-detect and AEGIS fingerprinting |
| Nmap | NPSL (custom, free for own/internal use; redistribution/embedding in commercial products needs a licence) | free | yes |   |
| Nuclei | MIT | free | yes |  Community templates are MIT; fastest way to cover known CVEs and common misconfigs |
| OWASP ZAP | Apache-2.0 | free | yes |  Docker baseline (passive+spider) in Profile A/B; active scan only Profile C. Best free DAST; replaces Burp Pro for automation |
| Burp Suite Community | Proprietary (PortSwigger) | free-limited: Community has NO automated scanner and no API automation. Burp Suite Professional is paid (about US$450-500/user/year - check portswigger.net) | no | zap Not integrated. Use as a manual proxy only. ZAP is the automated replacement |
| Nikto | GPL-2.0 | free | no |  Noisy |
| Wapiti | GPL-2.0 | free | no |   |
| w3af | GPL-2.0 | free | no |  Python 2 era; maintenance doubtful - not recommended |
| Schemathesis | MIT | free | no |   |
| RESTler | MIT | free | no |  Heavy stateful fuzzer; remote worker only |
| Semgrep CE | LGPL-2.1 engine; registry rules under Semgrep Rules License (internal/consulting use fine, don't resell rules) | free | yes |   |
| Bandit | Apache-2.0 | free | no |   |
| SonarQube Community Build | LGPL-3.0 | free | no |  Heavy (needs ~2-4 GB RAM + DB). Remote worker only. Free edition has no branch/PR analysis |
| CodeQL | GitHub CodeQL Terms: free for open-source and research ONLY | paid for private client code (GitHub Code Security, roughly US$30/active committer/month - check GitHub pricing) | no | semgrep Do not use on client private code without a paid licence. Use Semgrep |
| Gitleaks | MIT | free | yes |   |
| TruffleHog | AGPL-3.0 | free | no |  AGPL - fine for internal use; verifies secrets live (only do so with permission) |
| Checkov | Apache-2.0 | free | no |   |
| KICS | Apache-2.0 | free | no |   |
| Trivy | Apache-2.0 | free | yes |   |
| Grype | Apache-2.0 | free | no |  Overlaps Trivy; use as second opinion |
| Syft | Apache-2.0 | free | no |   |
| OSV-Scanner | Apache-2.0 | free | no |   |
| Dependency-Track | Apache-2.0 | free | no |  Server (JVM |
| OWASP Dependency-Check | Apache-2.0 | free | no |  Slow NVD sync; Trivy+OSV preferred |
| Renovate | AGPL-3.0 | free | no |  Remediation helper |
| testssl.sh | GPL-2.0 | free | yes |   |
| Greenbone Community Edition (OpenVAS) | GPL-2.0+ | free | no |  Community feed free; very heavy (several GB RAM). Remote worker only |
| OpenSCAP | LGPL-2.1 | free | no |   |
| Lynis | GPL-3.0 | free (Lynis Enterprise is paid) | no |  Needs shell on the server |
| Wireshark/TShark | GPL-2.0+ | free | no |   |
| Prowler | Apache-2.0 | free CLI (Prowler Cloud SaaS is paid) | no |   |
| ScoutSuite | GPL-2.0 | free | no |   |
| kube-bench | Apache-2.0 | free | no |   |
| kube-hunter | Apache-2.0 | free | no |  Maintenance status uncertain - verify via check_upstream |
| Docker Bench for Security | Apache-2.0 | free | no |   |
| Wazuh | GPL-2.0 (some components under other terms) | free | no |  Needs agent on the client server + Wazuh manager (4+ GB RAM). Remote worker; client must install agent |
| OSSEC | GPL-2.0 | free | no | wazuh  |
| Zeek | BSD-3 | free | no |  Needs network tap/pcap |
| Suricata | GPL-2.0 | free | no |  Needs traffic access |
| Sigma rules | DRL-1.1 | free | no |   |
| YARA | BSD-3 | free | no |   |
| osquery | Apache-2.0 / GPL-2.0 | free | no |  Needs install on the client host |
| Velociraptor | AGPL-3.0 | free | no |  Powerful - deploy only with explicit written client consent |
| ClamAV | GPL-2.0 | free | no |   |
| AIDE | GPL-2.0 | free | no |   |
| DefectDojo | BSD-3 (OSS edition) | free OSS; Pro edition is paid | no |  AEGIS has its own register; DefectDojo import is an optional export target |
| Faraday Community | GPL-3.0 | free community; paid tiers exist | no |   |
| Dradis CE | GPL-2.0 | CE free; Pro paid | no |  AEGIS has built-in HTML/CSV/JSON reporting instead |
