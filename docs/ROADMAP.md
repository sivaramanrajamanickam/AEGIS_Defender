# Roadmap (in order)
1. Live-run all adapters in Actions; fix any flag/format drift. 2. Katana/gau + endpoint inventory feeding ZAP/Nuclei.
3. Schemathesis API fuzzing with the test accounts (DONE: signed-in crawl, session and cross-account access checks). 4. Headless browser (Playwright) DOM/storage/CSP analysis.
5. Wazuh/osquery evidence importer (insider threat, FIM). 6. Prowler/Checkov cloud+IaC. 7. Optional LLM explainer
(scanner output treated as untrusted data; cannot change verification status). 8. PDF export, DefectDojo export.
9. **Host audit (your own PC/laptop and client servers):** Windows (Defender status, BitLocker, firewall, SMB1, RDP, local admins, autoruns,
   pending updates, via PowerShell + HardeningKitty/osquery) and Linux (Lynis, OpenSCAP, osquery, ClamAV/YARA). Same fix-guide UI. Needs the agent/script run on the machine itself.
10. Auto-import simple Nuclei exposure templates into AEGIS built-in signatures; EPSS/OSV-driven library matching.


## Added in v0.2
API exposure, rate-limit / login-lockout test (advanced profile), web malware indicators, public-bucket and dangling-DNS checks, Windows 10/11 + Linux host audit with open ports and live connections, ClamAV/Lynis/built-in web-shell scan, client-machine collectors, Windows .bat launchers.

## Next (not built)
- Prowler (AWS/Azure/GCP account configuration) - needs read-only credentials from the client; run by you, never stored.
- Match installed software to CVEs / CISA KEV for host audits.
- macOS host collector. Wazuh/osquery for behaviour over time.
- Authenticated role/permission matrix, Schemathesis API fuzzing, headless-browser DOM analysis.
