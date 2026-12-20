# Architecture

Three layers, so any scanner can be replaced without touching the intelligence engine.

```
Layer 3  Analyst interface    dashboard (web/static), HTML/JSON/CSV reports, history diff
Layer 2  AEGIS intelligence   scope.py  pipeline.py  correlation.py  risk.py  coverage.py  intel.py  modules/web.py
Layer 1  Security tools       adapters/*  (nuclei, nmap, zap, semgrep, gitleaks, trivy, testssl, subfinder, httpx)
Storage  SQLAlchemy -> PostgreSQL (prod) / SQLite (dev): projects, targets(+authorisation, scope), scans,
         tool_executions (raw output + parsed findings), findings, audit_events
```

Pipeline: `register_target` (authorisation + scope validated, target must be in scope) -> built-in web audit -> external tools
(profile-gated, resource-aware concurrency, timeout, raw output stored, failures visible) -> de-duplicate -> suppress -> KEV/EPSS
enrich -> attack paths -> priority -> coverage -> persist -> report.

Safety invariants (all covered by tests): every request and redirect hop passes `ScopeGuard`; expired authorisation blocks
requests mid-scan; profile cannot exceed what was authorised; advanced profile needs explicit approval; discovered
out-of-scope subdomains are dropped; evidence for secrets/exposed files is masked; dashboard renders scan data with
`textContent` only; API needs a bearer token and sets CSP/nosniff/frame-deny.

Original modules: see `docs/GAP_ANALYSIS.md`.
