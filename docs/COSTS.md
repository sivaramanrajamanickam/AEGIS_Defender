# Cost and licence notes (answer to: "if a tool is not free, tell the cost or use an alternative")

Prices and licences change; `tools/check_upstream.py` re-verifies repos weekly, but **check the vendor page before buying**.

| Product | Free? | What AEGIS does |
|---|---|---|
| Burp Suite Professional | Paid (roughly US$450-500 per user per year; verify at portswigger.net). Community edition has **no automated scanner** | Not integrated. **OWASP ZAP** (Apache-2.0, free) is the automated replacement. Keep Burp Community only as a manual proxy |
| CodeQL | Free for open-source/research only. Private client code needs GitHub Code Security (roughly US$30 per active committer per month; verify) | Not integrated. **Semgrep CE** (free) is used for SAST |
| SonarQube Community Build | Free, but heavy (2-4 GB RAM + DB) and no branch/PR analysis | Not integrated (remote worker later). Semgrep covers most of what is needed |
| Lynis Enterprise, Prowler Cloud, DefectDojo Pro, Faraday paid tiers, Dradis Pro | Paid add-ons | Free CLI/OSS editions only. AEGIS has its own register and reports, so DefectDojo/Dradis are not required |
| Nessus / Qualys / Acunetix / Invicti | Paid (not in the prompt, mentioned for completeness) | Not used. Greenbone Community Edition is the free equivalent for network CVE scanning (heavy; remote worker) |
| Nmap | Free for your own/internal use (custom NPSL licence); redistributing it inside a commercial product needs a licence | Used as an external tool only |
| Semgrep rules registry | Engine LGPL; rules under the Semgrep Rules License (fine for consulting, don't resell the rules) | Used as an external tool only |
| TruffleHog / Velociraptor / Renovate | AGPL: fine for internal use | Not integrated yet |

Running costs of this setup: GitHub Actions free tier = 2,000 minutes/month on **private** repos (unlimited on public repos),
which is plenty for occasional audits. Everything else is free software.
