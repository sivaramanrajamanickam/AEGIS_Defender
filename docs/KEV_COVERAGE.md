# How AEGIS looks for the flaws criminals are using now (auto-generated 2027-01-01)

CISA lists **1883** known exploited vulnerabilities.

| Way of finding it | Entries | Needs |
|---|---|---|
| Remote test, always run | 510 | only the address |
| Remote test that changes something on the target | 90 | the advanced profile (own or disposable systems) |
| Version comparison | 1722 | the version: shown by the site, read by the PC audit, or in an inventory file |
| Date of the last update | 115 | the PC audit or an inventory file |
| Product name only, a person must check | 33 | the product name |
| No way yet | 13 | CVE-2026-160777, CVE-2026-107105, CVE-2026-149566, CVE-2026-13403, CVE-2026-107101, CVE-2026-94182, CVE-2026-160616, CVE-2026-160618, CVE-2026-160619, CVE-2026-161211 |

An entry can have both a remote test and a version comparison. A product that shows nothing on the network and is in no inventory cannot be found by any of these. A clean result therefore never means 'free of these flaws'.

Proof: `docs/KEV_ONE_BY_ONE.md` (every entry on a simulated machine) and `docs/KEV_REAL_SOFTWARE.md` (real vulnerable programs).

## Makers with the most entries that have no remote test

| Maker | Entries | with remote test |
|---|---|---|
| Microsoft | 396 | 25 |
| Apple | 99 | 0 |
| Cisco | 106 | 17 |
| Google | 78 | 1 |
| Adobe | 84 | 16 |
| Linux | 33 | 0 |
| Oracle | 46 | 21 |
| Fortinet | 34 | 12 |
| Mitel | 20 | 3 |
| Android | 17 | 0 |
| Citrix | 27 | 11 |
| SonicWall | 21 | 6 |
| D-Link | 26 | 11 |
| Ivanti | 38 | 24 |
| Samsung | 15 | 2 |
| Mozilla | 13 | 0 |
| VMware | 26 | 13 |
| Trend Micro | 12 | 0 |
| Qualcomm | 12 | 0 |
| Zyxel | 14 | 4 |
| SAP | 16 | 7 |
| Arm | 9 | 0 |
| Palo Alto Networks | 17 | 9 |
| Broadcom | 9 | 2 |
| F5 | 11 | 4 |
