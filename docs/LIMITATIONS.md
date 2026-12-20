# What AEGIS can and cannot assess
* Black-box checks only see what the internet sees. No authenticated or business-logic testing yet.
* Absence of a finding in an area marked partial / not run / not assessed means nothing about that area.
* "confirmed" = AEGIS directly observed it. Nuclei/Trivy results are "likely"; ZAP/Semgrep are "needs manual" until a human verifies.
* Insider-threat, malware and file-integrity analysis require host access and agents (Wazuh/osquery) and are not implemented.
* Legacy-TLS probing depends on the local OpenSSL build; if it cannot test, the check says so and defers to testssl.sh.
* The Actions workflow and `install_tools.sh` pull `@latest` tools; pin versions for reproducible audits.
* ZAP, Nuclei, Nmap, Subfinder, testssl, Trivy, Semgrep and Gitleaks adapters have parser tests on format samples; they were not run
  against the live binaries in the development sandbox (no network/tools there). First live run happens in the GitHub Actions job.
