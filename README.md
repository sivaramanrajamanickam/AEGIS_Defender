> **New here? Start with [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md)** - step-by-step Windows setup with double-click `.bat` files.

# AEGIS Defender

Unified, automated website security assessment suite for consultants. Give it an **authorised** target; it runs the
common-weakness checks, orchestrates free open-source scanners, merges and ranks the results, and tells you exactly
what it did **and did not** test, so you can skip the boring basics and spend your time on the real problems.

> Never says a site is "secure". It lists findings, evidence, verification status and coverage gaps.

## What you get per finding

Every finding comes with: what it means in plain words, why it matters to the client, who should fix it and how long it takes,
numbered fix steps, **copy-paste snippets for the client's stack** (Nginx, Apache, IIS, Node, PHP, WordPress, Cloudflare, DNS),
and how to confirm the fix. Status tracking (To do / In progress / Fixed / Accepted risk) survives re-scans, and a one-click
**Client report** (plain language, no tool logs) is ready to send.

![Fix list](docs/ui_fix_list.png)

## Stays current with new attacks

* `aegis update` (and the daily `intel-update.yml` workflow) pulls CISA's Known Exploited Vulnerabilities catalogue, keeps an offline snapshot,
  and refreshes Nuclei community templates and the Trivy DB. Semgrep rules are fetched live on every scan.
* Every scan matches the technology it detects (Apache, nginx, PHP, WordPress, jQuery...) against recently exploited vulnerabilities and flags them
  as *needs manual verification* (version is usually unknown), plus EPSS probability for CVEs.
* Limit: AEGIS learns from vetted public feeds (KEV, EPSS, Nuclei/Semgrep community rules). It does **not** auto-ingest unvetted internet content.
  Built-in checks (`aegis/modules/web.py`, `aegis/remediation.py`) are updated by code changes; see docs/ROADMAP.md.

## What works today (v0.1)

| Area | Status |
|---|---|
| Scope + authorisation enforcement, expiry, rate limit, audit log | Done, tested |
| Built-in checks: security headers, cookies, HTTPS redirect, TLS cert/legacy protocols, CORS, exposed files (.env, .git, backups, phpinfo, actuator...), directory listing, JS secrets, source maps, outdated JS libs, mixed content, SRI, CSRF hints, SPF/DMARC/CAA, HTTP methods, GraphQL introspection | Done, tested against a local weak and hardened server |
| Tool adapters (parser-tested): Nuclei, Nmap, Subfinder, httpx, Semgrep, Gitleaks, Trivy, testssl.sh, OWASP ZAP | Parsers tested on format fixtures. **Live execution requires the tools installed**; run `aegis tools` |
| Correlation: cross-tool de-dup, root-cause grouping, suppressions, attack paths, scan diff | Done, tested |
| Risk ranking (documented formula), CISA KEV + EPSS enrichment | Done (KEV/EPSS need internet) |
| Coverage matrix: tested / partial / not run / not assessed | Done |
| Reports: HTML (print to PDF), JSON, CSV | Done |
| Dashboard + token-protected API | Done (basic) |
| Resume interrupted scans, adaptive concurrency | Done, tested |
| PostgreSQL (compose) / SQLite (default) | Done; Postgres tested in CI |

**Not built yet (shown as "not assessed" in every report, never faked):** authenticated role/permission matrix, rate-limit
testing, Wazuh/osquery/insider-threat, malware & file-integrity, cloud/Kubernetes audits, LLM analysis layer, Schemathesis/RESTler,
headless-browser DOM analysis. See `docs/ROADMAP.md`.

## Quick start (Windows 11 + WSL2, or any Linux/macOS)

```bash
pip install -e ".[dev]"
python -m pytest -q                      # 50 tests
aegis tools                              # which tools are installed AND really run; cost/licence/alternative for each
./scripts/install_tools.sh               # optional: install nuclei, nmap, subfinder, httpx, gitleaks, trivy, semgrep, testssl

aegis scan https://client.example \
  --authorised-by "Client Ltd - J. Tan" \
  --statement "Written permission, email 2026-12-18, ref PT-042" \
  --profile active_safe --max-rps 5
# -> aegis_<id>.html / .json / .csv

aegis scan https://client.example ... --repo ./client-source     # adds SAST, secrets, dependency + IaC scans
aegis serve                                                       # dashboard on http://127.0.0.1:8080 (token printed)
```

## Use GitHub Actions instead of your laptop

* **CI** (`ci.yml`): tests on Python 3.10/3.12/3.13, PostgreSQL run, self-security (Bandit, pip-audit, Gitleaks), Docker image to GHCR.
* **AEGIS assessment** (`aegis-scan.yml`): *Actions -> AEGIS assessment (manual) -> Run workflow*. Installs the scanners on a GitHub
  runner, runs the assessment, uploads `report.html/json/csv` as an artifact. Heavy tools never touch your ThinkPad.
* **Upstream check** (`upstream-check.yml`): weekly, verifies every registered tool still exists, is not archived, and its licence.
* **Release** (`release.yml`): tag `v*` builds a wheel/sdist release.

Keep this repository **private** if you will put client names/URLs in workflow inputs: inputs and artifacts are visible to
anyone with repo access, and on public repos run logs are public.

## Layout

```
aegis/            scope.py db.py models.py registry.py pipeline.py correlation.py risk.py coverage.py intel.py report.py cli.py api.py
aegis/adapters/   one adapter per external tool (command, parse, timeout, raw output retained)
aegis/modules/    original AEGIS checks (web.py)
aegis/registry/   tools.yaml: licence, cost, alternative, repo for 54 tools
tests/            50 tests; fixtures are format samples only, never used at runtime
docs/             ARCHITECTURE, CAPABILITY_MATRIX (generated), GAP_ANALYSIS, COSTS, LIMITATIONS, ROADMAP
```

## Legal

Only scan systems you own or have written permission to test. AEGIS refuses to start without an authorisation record, enforces
host scope on every request and every redirect, and blocks private IPs unless explicitly allowed. That does not replace a contract.

## Crawling and signed-in testing

`aegis scan URL ... --crawl-pages 300 --crawl-depth 5` follows links inside the authorised scope (GET only, never logout/delete/pay links).
`aegis scan URL ... --account user:alice --account admin:bob --accounts-authorised` logs in once per client-supplied test account (passwords from env `AEGIS_PASS_USER`, `AEGIS_PASS_ADMIN` or a hidden prompt; never on the command line), crawls as each user, and tests session handling and access control between them. Credentials are held in memory only and are scrubbed from every stored result. See `docs/SETUP_GUIDE.md`.

## Public demo
`aegis demo` serves a page where anyone can watch AEGIS scan the built-in sample site, and nothing else. See [docs/PUBLIC_DEMO.md](docs/PUBLIC_DEMO.md).
