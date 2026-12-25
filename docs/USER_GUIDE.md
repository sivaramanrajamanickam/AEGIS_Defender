# AEGIS - What each check does and how to explain it to a client

| Area | What AEGIS looks at | Typical client wording |
|---|---|---|
| Security headers, cookies, HTTPS, TLS, CORS, exposed files, methods, GraphQL | Built-in checks | "The site is missing seatbelts that every browser supports." |
| **API exposure** | Anonymous access to common API/data paths, open Elasticsearch, public metrics/debug pages, WordPress user list, API responses holding sensitive fields (values are never stored), verbose errors, weak JWTs | "Anyone on the internet can download X without logging in." |
| **Rate limiting** (Advanced only) | 30 quick requests; 8 failed logins with a made-up user (no real account is touched) | "An attacker can guess passwords all day without being slowed." |
| **Malware indicators** | Skimmers, miners, hidden iframes, SEO spam, packed code in served pages; webshells/backdoors on disk via `aegis malware-scan` or `aegis host --malware-path`; ClamAV if installed | "Code on the site is doing things the owner didn't put there." Treat as an incident. |
| **Cloud** | Public storage buckets referenced by the site; dangling DNS (subdomain takeover); guessed bucket names only if you opt in; account audit needs Prowler + read-only credentials (not yet integrated) | "A forgotten address still points to a service anyone can claim." |
| **CISA exploited list** | Every entry of the list is compared with what the site shows, what the computer audit reads, or a software list you give (`aegis kev-check list.csv`, columns `vendor,product,version`, optional `name,update,platform,last_update`) | "Criminals use this exact flaw today, and this version fixes it." |
| **Library flaws** (Advanced only) | Log4Shell, Shellshock, Rails and Spring flaws, asked at the addresses the site really has | "The site uses a building block with a known hole." |
| **Known keys** | Session cookies signed with a key that is printed in a manual | "The lock uses the key from the instruction book." |
| **Visitor view** (`--visitor-view`, or `aegis visitor-check URL`) | Opens pages like a customer, on a computer and on a phone: surprise redirects, hidden layers, copied typing, permission requests, outside scripts that changed, domain reputation. An outside script alone is never called a fault | "Something on your page works against your own customers." |
| **Shared caches and proxies** (Advanced, throw-away copy) | Private pages kept for strangers, poisoned pages, mixed-up requests | "One customer's page can be shown to the next." |
| **Stolen passwords** (`aegis password-check`) | Known leaked passwords, by the first five letters of a fingerprint; the password never leaves the computer | "This password is already on the criminals' list." |
| **Phishing** (`aegis phishing-check`) | A saved e-mail, a link, or look-alike names of your domain | "This message only pretends to come from your bank." |
| **Settings files** (`aegis lint FILE`) | OpenAPI descriptions and nginx, Traefik, Envoy or Caddy settings | "The door is open in the plan already." |
| **Staged penetration test** (`aegis pentest`) | All steps in order, on a throw-away copy on your own computer only | "A rehearsal burglary on a model of the house." |
| **Computer audit** | See SETUP_GUIDE Part 3 | "Your laptop's front door and windows." |

Confidence tags: **Confirmed** = AEGIS observed it directly. **Likely** = strong signal, verify. **Needs manual check** = a person must judge. Items that could not be read (for example BitLocker without Administrator rights) are listed as *not assessed*, never as weaknesses.

Commands: `aegis scan`, `aegis host`, `aegis malware-scan PATH`, `aegis kev-check FILE.csv`, `aegis visitor-check`, `aegis password-check`, `aegis phishing-check`, `aegis pentest`, `aegis lint`, `aegis report`, `aegis update`, `aegis serve`, `aegis tools`.

If a site does not answer, AEGIS says **NOT ASSESSED** and ends with exit code 3. That is never a clean result.

Which layer is looked at by what:

| Layer | Part of AEGIS |
|---|---|
| 1. The site's own program | `aegis scan`, `aegis pentest` |
| 2. Outside scripts and services | Visitor view: list of outside addresses, comparison with the maker's original, change since the last look (`--remember FILE`) |
| 3. What happens in the visitor's browser | Visitor view |
| 4. DNS, certificate, domain reputation | Web checks and visitor view |
