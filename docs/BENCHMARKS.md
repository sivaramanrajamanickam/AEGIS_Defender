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
"With source code" means that AEGIS was also given the program's files, as an owner can do. The two kinds of score are never mixed.

Clean copy of the sample lab: 0 false alarms on 20 checks. Repaired and secure copies of the API challenges: 0 false alarms. A clean scan is not evidence that an application is secure.

Runtime, memory, recall per category, signed-in accounts and skipped checks of each run are in the `RESULT-JSON` line of its log and in the uploaded `bench-out/` files.

### How far to trust these numbers
- **AEGIS was improved while looking at these very targets.** The scores show what it can do on them. They are not an unbiased forecast for an unknown site; expect less there.
- **The checklist was corrected on 25 December 2026.** Some rules had given a point for the wrong finding, for example "an admin page opens" for "comments can be deleted by others". Each item is now tied to the address of its own weakness. The older Nua numbers (37 and 41 of 100) were made with the looser rules, so they were a little too high, and they cannot be compared directly.
- No lab address, answer or password is written into the scanner. What a lab's README hands to its testers (accounts, sample tokens, start addresses) is handed to AEGIS too.
- phpMyAdmin and phpLiteAdmin are judged by the version they show, not by an attack.
- For the firewall challenge, the information line "no firewall noticed" counts as found.
- One run per score. FaultLine 050 was missed in one run and found in the next ones.

### Still missed
- **Nua labs without source code, 20 of 100.** Nearly all are addresses that no page, script or error message mentions:
  lab 1 RSS import, static-file and admin-log reading, debug page, webhook, image proxy; lab 2 Tomcat upload, backup, download page; lab 3 two XML imports, YAML import, admin settings, debug API, admin logs, receipts, order deletion; lab 5 Struts, admin key file, comment deletion.
  AEGIS does not guess hundreds of addresses. With the source code it finds all of them.
- **FaultLine:** 004 (the app's own query fails in every run, so there is no difference to see) and 026 (archive extraction: AEGIS names it for a person to check). The older catalogue list also leaves out the pages where saved comments are shown.
- **API challenges:** four need a person, because the proof would disturb other users or the finding may be intended: `auth-not-verified`, `proxy-path-bypass`, `proxy-request-smuggling`, `proxy-http2-authority-spoofing`.
- **NodeGoat** (CSRF) and **WrongSecrets** (secret in page): one item each needs a person.

## How each suite is run
- **FaultLine:** `python -m bench.faultline`. The apps link to nothing, so AEGIS is given addresses, methods and parameter names, never the kind of flaw. Not the official FaultLine scorer.
- **Nua labs:** `nua-bench.yml`. Checklists come from the labs' README tables. Each lab runs twice, without and with its source code. Where a lab has a sign-up page, two ordinary users are made there.
- **API challenges:** `api-challenges.yml`. Each challenge runs weak and repaired. All 119 are in the manifest.
- **CISA list:** `kev-lab.yml`.

## Queued
OWASP Benchmark, VulnerableApp, Mutillidae, bWAPP, AltoroJ, RailsGoat. Adding targets is paused; engines come first.
