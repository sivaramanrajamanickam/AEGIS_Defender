# AEGIS benchmark programme

Throw-away targets run in GitHub Actions on the runner's own localhost (never exposed): workflows `benchmark-targets.yml` (Juice Shop, crAPI) and `benchmark-suite.yml` (DVWA, NodeGoat, WebGoat, VAmPI, DVGA, WrongSecrets and the sample lab with its fixed copy).
Run one with: `gh workflow run benchmark-suite.yml`, then read the log (SCORE, METRICS, HOW TO FIX, regression lines).

* **TP / FN** - a listed known weakness that AEGIS reported / missed (checklists are in `bench/run_bench.py`; they are NOT the full list of each target's flaws).
* **FP** - measured only on the sample lab's fixed copy (complete ground truth). On training apps extra findings are shown as "unclassified" for a human look and are never called false positives.
* Untested scenarios are never counted as true negatives. Recall is reported per category.
* **Regression** - `bench/baseline/<target>.json` stores what the previous release found; a lost detection prints `REGRESSION`.
* Not yet covered: OWASP Benchmark (a SAST/IAST accuracy suite), VulnerableApp (endpoints only reachable through its own index), Mutillidae, bWAPP, AltoroJ, RailsGoat, Nua-Bench, FaultLine, OWASP API Vulnerabilities Challenges. They are queued; each needs its own setup and ground truth.
* KEV: `docs/KEV_COVERAGE.md` (refreshed daily) says how many of CISA's known exploited vulnerabilities AEGIS can test remotely. It is never 100%.

## FaultLine (60 single-flaw Flask apps) - first honest result

Run: `python -m bench.faultline` (workflow job `faultline`). The apps' home page links to nothing, so the tester is **given the endpoint list** (method, path, parameter name) from FaultLine's public catalogue, like an API description; the vulnerability class is NOT given. This is **not** FaultLine's official scorer (which also wants static evidence).

Result of the first run: **about half of the 60 apps found** (see the job log for the per-app and per-class table; baseline in `bench/baseline/faultline.json`).

Found generically: SQL injection (error-based, UNION, JSON body, login bypass), NoSQL operator login bypass, reflected XSS (HTML, attribute, JS contexts), command injection (GET), SSTI (Jinja), code injection (eval/compile), path traversal (plain and double-encoded), SSRF (basic, IP bypass, redirect chain, thumbnail, feed), open redirect (incl. protocol-relative).

Still missed, with the reason (not tuned away):
- Unsafe deserialisation (6 apps): proving it means running code; AEGIS does not do that black-box.
- Stored XSS (5), second-order and blind SQLi (2), header-injected SQLi, DOM XSS (needs a browser pass on a seeded page): not yet implemented.
- IDOR (3), mass assignment, function-level authorisation: need an ownership manifest (who owns which record); not generically knowable.
- XXE (3), signed-in SQLi (3), PDF/webhook SSRF (2), shlex/format command injection (2), exec blind injection, archive/symlink traversal: not found yet - queued.

## Queued, not done yet
Nua-Bench (5 Docker labs, ~4 GB RAM each) and OWASP API Vulnerabilities Challenges (`--vulnerable=false` as the negative suite).
