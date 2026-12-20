# Gap analysis and original AEGIS modules

| Module | Problem | Why existing tools are not enough | Accuracy limits |
|---|---|---|---|
| `modules/web.py` headers/cookies/CORS/TLS/exposed-files/JS | Clients repeatedly have the same basic issues; running 5 tools and merging output is slow | ZAP/Nuclei cover parts, differently named and noisy; none give one consistent, scope-enforced, evidence-masked result with soft-404 handling | Signature-based; JS-rendered pages not analysed; apex-domain detection for DNS is naive for exotic TLDs |
| `correlation.py` | Same weakness reported by 3 tools as 3 findings | DefectDojo dedupes by hash only | Equivalence list is hand-maintained (`EQUIV`); unknown titles are not merged |
| `coverage.py` | "Scanners found nothing" read as "secure" | No scanner reports what it did not test | Catalogue is manual; extend when adding modules |
| `risk.py` | Severity alone mis-orders work | Tool severities are not comparable | Technical severity only; no business-asset value |
| `attack paths` | Individual findings hide chains | Rare in free tools | Rule-based (6 chains), not graph search |
| `scope.py` | Scanners don't enforce engagement scope | Each tool has its own include list | Host/path/IP based; cannot stop a tool that itself follows links out of scope, so adapters pass only in-scope targets |

Not covered yet (gaps remain): authenticated role matrix / BOLA, business logic, rate limiting, host-based insider threat,
malware/FIM, cloud posture. Free tools exist for most (Schemathesis, Wazuh, osquery, ClamAV/YARA, Prowler) and are on the roadmap.
