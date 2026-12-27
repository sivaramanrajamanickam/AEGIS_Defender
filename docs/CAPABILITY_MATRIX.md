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
| Known CVEs for detected server software versions (Apache, nginx, PHP, WordPress, IIS...) | aegis-vulns | version visible in headers/page + internet (NVD) | Only versions the server reveals; hidden versions cannot be matched |
| Known CVEs & misconfigurations (templates) | nuclei | nuclei + profile active_safe | - |
| Web DAST (XSS/injection/session) | zap | ZAP via Docker + profile active_safe | Baseline is passive+spider; active scanning needs profile advanced |
| Network ports & service exposure | nmap | nmap + profile active_safe | - |
| Subdomain discovery | subfinder, aegis-leaks | subfinder | Passive sources only |
| What strangers already know: certificate logs, Shodan's stored entry, archived documents | aegis-leaks | internet; no traffic to the site | Search engines, public program code and leaked e-mail lists must be searched by hand; AEGIS gives the links |
| Hidden pages and folders found by trying common names | gobuster | optional: gobuster + --with gobuster, profile active_safe | A short list of about 270 names; a page with an unusual name stays unseen |
| Technology fingerprinting | httpx_pd, web:headers | - | - |
| Source-code analysis (SAST) | semgrep | source repository path | - |
| Secrets in repository history | gitleaks | source repository path | - |
| Dependency vulnerabilities / IaC | trivy | source repository path | - |
| Site crawl: pages, forms, scripts, parameters (all in-scope hosts) | web:crawl, katana | profile active_safe | GET-only, bounded by page/depth/time limits shown in the scan; JavaScript-rendered links and pages behind forms are not discovered |
| Signed-in testing: login, session handling, access control between accounts/roles | web:authenticated | client-supplied test accounts (two or more roles for access-control comparison) | Compares what each account can fetch; forms are never submitted; business-logic and data-changing abuse still need a human. Manual visible-window login is UNTESTED LIVE (only simulated in tests) - confirm with a throw-away staging account first |
| Object-level access (BOLA/IDOR): neighbouring ids, API calls by another role, API without login, token weaknesses | web:authenticated | client-supplied test account(s); two roles for cross-role API comparison; unsigned-token test needs profile advanced | GET only. Candidates are needs_manual: AEGIS cannot know who is meant to see which record. State-changing authorisation (POST/PUT/PATCH/DELETE), mass assignment and business logic are NOT tested |
| Write/delete access control with ground truth (identity matrix on seeded disposable records), mass assignment, CSRF, account enumeration, SSRF call-back | web:authenticated | two or more test accounts + a manifest + profile advanced + write-test approval; records must be disposable | Only the records and requests named in the manifest are touched; each change is verified by the owner and restored. Anything not in the manifest is NOT tested |
| Cross-site scripting proven by running a marker payload in a real browser (reflected + DOM-based) | web:runtime-xss | profile advanced + JavaScript crawl + a browser installed | GET only, fragment and query parameters of crawled pages; stored XSS and XSS behind forms are NOT tested |
| Input handling probes: reflected input, SQL error, open redirect | web:param-probes | profile advanced (explicit approval) | GET parameters only, one harmless value each; stored and blind injection, forms and uploads are tested only with write-test approval on a disposable target |
| Old / forgotten URLs from web archives, checked for ones that still answer | gau, waybackurls, aegis-history | gau or waybackurls + internet; no traffic to the site until the live check | Only URLs the public archives ever saw; the live check covers the most interesting 40 |
| Several steps and several people: a record made by one account is read, changed and deleted by another; steps skipped; prices and amounts changed | web:multi-step | profile advanced + write-test approval + a target marked disposable; two ordinary accounts for person against person | Uses the forms the site shows. What a rule of the business should be, only the owner knows: see the next line |
| Business rules (who may approve what, limits, refunds) | **none (gap)** | human tester | Only skipped steps, prices sent by the browser and negative amounts are tested automatically; the rest is manual |
| Every input as the right user and with every option (template injection, XML and YAML, server-side requests, redirects, pages that give away keys) | web:every-mode | profile advanced + write-test approval + a target marked disposable | Blind server-side requests are proved only when the target runs on the same machine as AEGIS |
| Known programs beside the site (Tomcat, Struts, phpMyAdmin, test mailboxes) | web:known-products | profile advanced + write-test approval + a target marked disposable | A few flaws are proved safely; the others are judged by version number |
| Stolen and weak passwords: leaked lists on the site, sign-up accepts leaked passwords | web:credentials | profile active_safe; the sign-up test needs a disposable target | Real people's passwords are never tried. Use `aegis password-check` for your own list |
| Phishing signs on the site's own pages | web:malware-page | - | For e-mails, links and look-alike names use `aegis phishing-check`; a clean answer is no proof that a message is safe |
| What the site does to its visitors: surprise redirects, invisible covers, stolen typing, unasked downloads and permission requests, outside scripts and their reputation | web:visitor-view | --visitor-view + a browser installed | A few visits only: bad adverts are shown to some visitors, so 'nothing seen' is no proof. A hacked router or DNS on the visitor's own side cannot be seen |
| WebSockets, AI and MCP endpoints, Firebase, gRPC, webhooks, login-provider settings, old TLS flaws | web:web-services | profile advanced; webhooks and Firebase sign-up need a disposable target | Firebase at Google's own addresses is tested only when those are in the approved scope |
| Shared caches: private pages kept for strangers, poisoned pages, errors kept for everybody, request smuggling | web:shared-cache, web:proxy-cache | profile advanced; planting tests need a disposable target | - |
| Rate limiting / brute-force protection | web:ratelimit-burst, web:ratelimit-login | profile advanced (explicit approval) | Home-page burst and login-form throttling with a random non-existent user; no real accounts touched |
| Insider threat / admin activity / persistence | **none (gap)** | Wazuh/osquery agent or log access | NOT IMPLEMENTED yet (needs host access) |
| Malware indicators in served pages/scripts | web:malware-page | - | Signature/heuristic only; a clean result does not prove a site is clean. Server-side files: use host audit / aegis malware-scan |
| Cloud exposure: public buckets, dangling DNS | web:cloud-buckets, web:dangling-dns | profile active_safe | No credentials needed. Account configuration audit (IAM, logging, encryption) needs Prowler with read-only credentials |
| Unauthenticated API / data-store / debug endpoint exposure | web:api-exposure | profile active_safe | Read-only GETs on a curated path list plus endpoints found by crawling; cannot judge business intent - results are needs_manual unless data is plainly sensitive |

## Tool inventory: licence, cost, integration

| Tool | Licence | Cost | Integrated | Alternative / note |
|---|---|---|---|---|
| Subfinder | MIT | free | yes |  Passive subdomain enumeration |
| httpx (ProjectDiscovery) | MIT | free | yes |  Binary may be named httpx-toolkit on Debian/Kali to avoid clash with the Python httpx CLI |
| Katana | MIT | free | yes |  GET-only crawl that also reads JavaScript files for endpoints; stays on the exact host and never follows logout/delete links |
| OWASP Amass | Apache-2.0 | free | no |  Heavy; run on a remote worker |
| gau | MIT | free | yes |  Reads old URLs from public web archives (Wayback, Common Crawl, OTX, URLScan): sends no traffic to the target |
| waybackurls | MIT | free | yes |  Old URLs from the Internet Archive only; sends no traffic to the target |
| WhatWeb | GPL-2.0 | free | no |  Overlaps httpx -tech-detect and AEGIS fingerprinting |
| Gobuster | Apache-2.0 | free | yes |  OPTIONAL, runs only when you name it: tries a short list of names to find hidden pages and folders |
| sqlmap | GPL-2.0-or-later with extra terms (free to run; embedding in a closed product needs a licence) | free | yes |  OPTIONAL, runs only when you name it and only on a test copy: detection only, nothing is read from the database |
| XSStrike | GPL-3.0 | free | yes |  OPTIONAL, runs only when you name it and only on a test copy |
| Nmap | NPSL (custom, free for own/internal use; redistribution/embedding in commercial products needs a licence) | free | yes |   |
| Nuclei | MIT | free | yes |  Community templates are MIT; fastest way to cover known CVEs and common misconfigs |
| Nuclei (CISA known-exploited list) | MIT | free | yes |  Same program as above; only the tests for flaws on CISA's list, run first with their own time limit |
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
| ClamAV | GPL-2.0 | free | no |  Used by aegis host / malware-scan (host runner), not a website adapter |
| AIDE | GPL-2.0 | free | no |   |
| DefectDojo | BSD-3 (OSS edition) | free OSS; Pro edition is paid | no |  AEGIS has its own register; DefectDojo import is an optional export target |
| Faraday Community | GPL-3.0 | free community; paid tiers exist | no |   |
| Dradis CE | GPL-2.0 | CE free; Pro paid | no |  AEGIS has built-in HTML/CSV/JSON reporting instead |
