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
| **Unlocked addresses** (`aegis code-check FOLDER`) | Reads your site's source code and lists every address that shows or changes data without asking for login and role | "This door has no lock, although nobody sees the door." |
| **Signs of a break-in** (`aegis log-check FILE`) | Apache, Nginx, IIS, JSON and SSH logs: a login that worked after many wrong ones, secret files handed out, lists copied, scripts that changed data | "Did somebody already walk through the open door?" |
| **Suspicious file** (`aegis file-check FILE`) | Real type, hidden code, macros, tricky names; with free keys also VirusTotal and MalwareBazaar, by fingerprint only | "This picture is really a program." |
| **Changed files** (`aegis watch-files FOLDER`) | What is new, changed or gone since the last look | "Somebody else has been editing your site." |
| **Open ports** (Nmap, then the CVE database) | Which program and version answers on each open port, its known flaws, and whether ready-made attack code is public (Exploit-DB, Metasploit) with a plain explanation of the attack. AEGIS never runs it | "Your file server is from 2011, and a ready-made key for it is on the internet." |
| **Attack code look-up** (`aegis exploits CVE-2017-0144`, `aegis exploits openssh 7.2`) | The same list that `searchsploit` reads, and Metasploit's module list | "Beginners can use this flaw, so repair it first." |
| **Leak search** (part of every scan with internet) | Certificate logs, Shodan's stored entry, documents and old pages in the web archive, and links for the searches only you can do. The site gets no request from this | "This is what a stranger knows before touching your site." |
| **Optional tools** (`--with gobuster,sqlmap,xsstrike`) | Gobuster tries about 270 names to find hidden pages. sqlmap and XSStrike look for database and script holes, only on a test copy | "We also tried the doors that no sign points to." |
| **Staged penetration test** (`aegis pentest`) | All steps in order, on a throw-away copy on your own computer only | "A rehearsal burglary on a model of the house." |
| **Computer audit** | See SETUP_GUIDE Part 3 | "Your laptop's front door and windows." |

Confidence tags: **Confirmed** = AEGIS observed it directly. **Likely** = strong signal, verify. **Needs manual check** = a person must judge. Items that could not be read (for example BitLocker without Administrator rights) are listed as *not assessed*, never as weaknesses.

Commands: `aegis scan`, `aegis host`, `aegis malware-scan PATH`, `aegis kev-check FILE.csv`, `aegis visitor-check`, `aegis password-check`, `aegis phishing-check`, `aegis pentest`, `aegis exploits`, `aegis lint`, `aegis code-check`, `aegis log-check`, `aegis file-check`, `aegis watch-files`, `aegis report`, `aegis update`, `aegis serve`, `aegis tools`.

If a site does not answer, AEGIS says **NOT ASSESSED** and ends with exit code 3. That is never a clean result.

Which layer is looked at by what:

| Layer | Part of AEGIS |
|---|---|
| 1. The site's own program | `aegis scan`, `aegis pentest` |
| 2. Outside scripts and services | Visitor view: list of outside addresses, comparison with the maker's original, change since the last look (`--remember FILE`) |
| 3. What happens in the visitor's browser | Visitor view |
| 4. DNS, certificate, domain reputation | Web checks and visitor view |

## Optional tools: Gobuster, sqlmap and XSStrike

They never start by themselves. Name them with `--with`, or tick them in the dashboard under **New assessment**.

- **Nmap** finds the program and version behind a port. **Gobuster** finds pages and folders that nothing links to. They answer different questions.
- `aegis scan https://your-site --with gobuster ...` is slow on purpose and only reads. Ask the owner and the hosting company first: many hosts block such searches.
- `aegis pentest http://127.0.0.1:8000 --throwaway --with sqlmap,xsstrike ...` runs the other two on a copy on your own computer. sqlmap is limited to detection: nothing is read out of the database.
- Install: `go install github.com/OJ/gobuster/v3@latest`, `pip install sqlmap`, and XSStrike from github.com/s0md3v/XSStrike with a small start command named `xsstrike`. AEGIS has its own checks for database and script holes, so a scan is complete without them.

## For your own website: code, logs and files

All four run on your own computer, in the dashboard under **My website's files** or as commands. Nothing is changed and no file is uploaded.

1. `aegis code-check C:\sites\school` lists the unlocked addresses. Repair the ones marked critical first.
2. `aegis log-check access.log` looks whether somebody has already used them. Ask your hosting company for the log if you cannot find it.
3. `aegis file-check C:\sites\school` looks for back doors. A single download works too.
4. `aegis watch-files C:\sites\school` remembers the clean state. Run it again once a week, and with `--accept` after your own updates.

**Free keys (optional):** make an account at virustotal.com and at auth.abuse.ch, then set `AEGIS_VT_KEY` and `AEGIS_ABUSECH_KEY` on your computer. The free VirusTotal key is for private use with few questions, so AEGIS waits 15 seconds between files and asks about 40 at most. Never put a key into a repository.

**Private data:** logs hold visitors' addresses, and source code can hold passwords. Keep both, and the reports, out of public repositories.
