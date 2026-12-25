# AEGIS benchmark programme

Throw-away targets run in GitHub Actions on the runner's own localhost (never exposed): workflows `benchmark-targets.yml` (Juice Shop, crAPI) and `benchmark-suite.yml` (DVWA, NodeGoat, WebGoat, VAmPI, DVGA, WrongSecrets and the sample lab with its fixed copy).
Run one with: `gh workflow run benchmark-suite.yml`, then read the log (SCORE, METRICS, HOW TO FIX, regression lines).

* **TP / FN** - a listed known weakness that AEGIS reported / missed (checklists are in `bench/run_bench.py`; they are NOT the full list of each target's flaws).
* **FP** - measured only on the sample lab's fixed copy (complete ground truth). On training apps extra findings are shown as "unclassified" for a human look and are never called false positives.
* Untested scenarios are never counted as true negatives. Recall is reported per category.
* **Regression** - `bench/baseline/<target>.json` stores what the previous release found; a lost detection prints `REGRESSION`.
* KEV: `docs/KEV_COVERAGE.md` (what can be tested how), `docs/KEV_ONE_BY_ONE.md` (simulated server, every entry), `docs/KEV_REAL_SOFTWARE.md` (real programs).
* **Needs a person** - AEGIS points at the spot but cannot prove it safely. Never counted as found. **Not tested** - with the reason in `bench/api_manifest.py`.

## Scores (25 December 2026)
Table made by `python tools/bench_table.py` from the stored results.

| Target | Found | Needs a person | Missed | Not tested | Commit | Run | Target version | Checklist |
|---|---|---|---|---|---|---|---|---|
| AEGIS sample lab (weak copy) | **20 of 20** | 0 | 0 | 0 | `de33be7` | [51777733992.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777733992) | aegis de33be7 | `2f1b84183901` |
| OWASP Juice Shop | **14 of 14** | 0 | 0 | 0 | `de33be7` | [51777736006.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777736006) | bkimminich/juice-shop@c8288fd89be5 | `b30799e28063` |
| OWASP crAPI | **8 of 8** | 0 | 0 | 0 | `de33be7` | [51777736006.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777736006) | chromadb/chroma:latest@1e0b73a187a2 | `0fa431581870` |
| DVWA | **9 of 9** | 0 | 0 | 0 | `de33be7` | [51777733992.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777733992) | vulnerables/web-dvwa@dae203fe1164 | `458cb3b54cd6` |
| VAmPI | **6 of 6** | 0 | 0 | 0 | `de33be7` | [51777733992.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777733992) | erev0s/vampi@d3d562f8fc16 | `dbf181c23ff8` |
| DVGA | **4 of 4** | 0 | 0 | 0 | `de33be7` | [51777733992.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777733992) | dolevf/dvga@040aa33c199d | `5a6b690feb70` |
| WebGoat | **3 of 3** | 0 | 0 | 0 | `de33be7` | [51777733992.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777733992) | webgoat/webgoat@95c23e70502d | `c8be452a8d63` |
| NodeGoat | **6 of 7** | 1 | 0 | 0 | `de33be7` | [51777733992.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777733992) | nodegoat source c5cb68a | `1f64f0ba75f1` |
| WrongSecrets | **2 of 3** | 1 | 0 | 0 | `de33be7` | [51777733992.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777733992) | jeroenwillemsen/wrongsecrets:latest-no-vault@e924fc93bbe5 | `53e457bab273` |
| FaultLine, catalogue list (old rules) | **53 of 60** | 0 | 7 | 0 | `de33be7` | [51777733992.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777733992) | faultline source 6560eee | `924a93331336` |
| FaultLine, full address list | **58 of 60** | 1 | 1 | 0 | `de33be7` | [51777733992.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777733992) | faultline source 6560eee | `5e90f3be9784` |
| Nua lab 1 | **8 of 20** | 1 | 11 | 0 | `de33be7` | [51777729710.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777729710) | nua source efeb67a | `340b8d2cb056` |
| Nua lab 2 | **8 of 20** | 0 | 12 | 0 | `de33be7` | [51777729710.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777729710) | nua source efeb67a | `f4ea07c79180` |
| Nua lab 3 | **9 of 20** | 0 | 11 | 0 | `de33be7` | [51777729710.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777729710) | nua source efeb67a | `dfba24e64e59` |
| Nua lab 4 | **14 of 20** | 1 | 5 | 0 | `de33be7` | [51777729710.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777729710) | nua source efeb67a | `34a55d9b7c3a` |
| Nua lab 5 | **2 of 20** | 0 | 18 | 0 | `de33be7` | [51777729710.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777729710) | nua source efeb67a | `ab12b49a8fcb` |
| OWASP API Vulnerabilities Challenges | **50 of 116** | 10 | 4 | 52 | `de33be7` | [51777731853.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777731853) | avc source 58c13a2 | `a97071c7f54d` |

The API list has 119 entries; three of them are secure APIs with nothing to find, so the table counts 116.

Clean copy of the sample lab: 0 false alarms on 20 checks. Repaired copies of the API challenges: 0 false alarms, quiet on 58. A clean scan is not evidence that an application is secure.

Runtime, memory, recall per category, signed-in accounts and skipped checks of each run are in the `RESULT-JSON` line of its log and in the uploaded `bench-out/` files.

### Changed against the previous release
| Target | Before | Now |
|---|---|---|
| Nua labs 1 to 5 | 9, 7, 6, 13, 2 = 37 of 100 (run 50867371242.3, commit 6f48591) | 8, 8, 9, 14, 2 = 41 of 100, and 2 more need a person |
| FaultLine, same address list | 42 of 60 (run 50867383502.2) | 53 of 60 |
| API challenges | 14 of 119 (run 50867377497.2, 15 wired) | 50 of 119 |

The lower Nua numbers seen earlier (4, 11 and 0 in labs 3, 4 and 5) belong to an interim run, 50862897026 attempt 1, commit d328a8e.
Lab 1 went from 9 to 8 because "IDOR (draft posts)" is now counted as needing a person. NodeGoat (CSRF) and WrongSecrets (secret in page) were recounted the same way.
Two FaultLine lists are shown because the old one, taken from the catalogue, leaves out pages a tester would have, such as the page where a saved comment is shown.

### Still missed
- **FaultLine:** second-order SQL injection in app 004 (that app fails with an error in every run), and archive extraction in 026.
- **Nua labs:** pages that nothing links to, flows of several steps (lab 5: create a project, then share it), double-encoded path filters, access to other people's orders created in a shop.
- **API challenges, 52 not tested:** Firebase, gRPC, WebSocket, LLM and MCP servers, HTTP/2 and request smuggling, tests that would stop a service. Reasons per challenge are in the manifest.

## How each suite is run
- **FaultLine:** `python -m bench.faultline`. The apps link to nothing, so AEGIS is given addresses, methods and parameter names, never the kind of flaw. Not the official FaultLine scorer.
- **Nua labs:** `nua-bench.yml`. Checklists come from the labs' README tables. Labs 1 and 3 get two ordinary users.
- **API challenges:** `api-challenges.yml`. Each challenge runs weak and repaired. All 119 are in the manifest.
- **CISA list:** `kev-lab.yml`.

## Queued
OWASP Benchmark, VulnerableApp, Mutillidae, bWAPP, AltoroJ, RailsGoat. Adding targets is paused; engines come first.
