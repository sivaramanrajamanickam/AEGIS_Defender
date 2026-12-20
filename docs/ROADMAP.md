# Roadmap (in order)
1. Live-run all adapters in Actions; fix any flag/format drift. 2. Katana/gau + endpoint inventory feeding ZAP/Nuclei.
3. Schemathesis + authenticated role matrix (test accounts). 4. Headless browser (Playwright) DOM/storage/CSP analysis.
5. Wazuh/osquery evidence importer (insider threat, FIM). 6. Prowler/Checkov cloud+IaC. 7. Optional LLM explainer
(scanner output treated as untrusted data; cannot change verification status). 8. PDF export, DefectDojo export.
9. **Host audit (your own PC/laptop and client servers):** Windows (Defender status, BitLocker, firewall, SMB1, RDP, local admins, autoruns,
   pending updates, via PowerShell + HardeningKitty/osquery) and Linux (Lynis, OpenSCAP, osquery, ClamAV/YARA). Same fix-guide UI. Needs the agent/script run on the machine itself.
10. Auto-import simple Nuclei exposure templates into AEGIS built-in signatures; EPSS/OSV-driven library matching.
