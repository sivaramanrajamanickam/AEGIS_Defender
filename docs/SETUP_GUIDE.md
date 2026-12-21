# AEGIS Defender - Complete Setup and Usage Guide

Written for Windows 10/11. Linux notes are in Part 3. Nothing here needs coding.

**Contents:** 0 What AEGIS is (and costs) | 1 Install | 2 Scan a client website (crawl, signed-in, JavaScript sites, ZAP) | 3 Check a PC, laptop or server (ports, malware, software CVEs) | 4 GitHub runs | 5 Updates | 6 Quick command reference | 7 Troubleshooting | 8 Limits to tell clients

---
## Part 0 - What AEGIS is
A set of free tools behind one dashboard. It finds weaknesses in a client's website or computer, says in plain words why each matters, and gives the exact steps and copy-paste snippets to fix it, so you can explain it to the client and repair it yourself.
- **Cost:** everything built in is free. ZAP replaces Burp Pro; Semgrep replaces CodeQL. Optional: a free NVD key (Part 3) makes software-CVE lookups much faster. GitHub free minutes limit heavy scans on GitHub (Part 4).
- **What a CVE is:** a public ID (e.g. CVE-2024-1234) for one known flaw in a specific product version. AEGIS matches the client's software versions against these lists and marks the ones attackers are actively exploiting (CISA KEV).
- **Honesty rule:** AEGIS never says a site is "secure". Every report lists what was tested and what was NOT.

## What you need
- A Windows 10/11 laptop with internet, about 2 GB free disk (10 GB more only if you add Docker).
- Permission to test whatever you scan (the client's written OK). AEGIS asks for it every time and records it.

---
## Part 1 - Install (once, about 10 minutes)

1. **Get the files.** Open https://github.com/sivaramanrajamanickam/AEGIS_Defender , click the green **Code** button, then **Download ZIP**. Right-click the ZIP, **Extract All**, and put the folder somewhere permanent, e.g. `C:\AEGIS_Defender`.
   (If you use Git: `git clone https://github.com/sivaramanrajamanickam/AEGIS_Defender.git`)
2. Open the folder, then the **windows** folder. **Double-click `1_SETUP.bat`.**
   - If Windows shows "Windows protected your PC", click **More info > Run anyway** (it is a plain text script; you can open it in Notepad first).
   - It looks for Python 3.10+. If missing it offers to install it with winget. After Python installs, **close the window and run `1_SETUP.bat` again.**
   - It creates a private environment (`.venv`), installs AEGIS, and creates your dashboard password in `.aegis_token`.
   - It asks if you want Nmap and Docker. **Say N to Docker for now** - heavy scanners are easier on GitHub (Part 4).
3. When it says **DONE**, installation is finished.

> The repo is public. **Make it private** (GitHub > Settings > Danger zone) before you ever put client names or addresses into it.

---
## Part 2 - Scan a client website

**Easiest (dashboard):**
1. Double-click **`windows\2_START_DASHBOARD.bat`**. A black window shows a password and the browser opens `http://127.0.0.1:8080`.
2. Paste the password, click **Sign in**.
3. Go to **New assessment**. Fill in:
   - *Website address* - e.g. `https://client.example`
   - *Authorised by* and *Authorisation reference* - who agreed and where (e.g. "email 18 Dec 2026, ref PT-042"). The scan refuses to start without these and stops when the authorisation expires.
   - *How deep* - **Active-safe** is the normal choice. Choose **Advanced** only if the client explicitly agreed to rate-limit / login-lockout testing, and tick the approval box.
4. Click **Start assessment**. You can leave the page. When it finishes you land on the **Fix list**.

**One-click alternative:** double-click `windows\3_SCAN_WEBSITE.bat`, answer 3 questions, and it opens an HTML report from `Documents\AEGIS_reports`.

### Scanning the whole site, and signed-in as a user

**Crawling (on by default).** AEGIS follows the links on the site, page after page, and runs its checks on what it finds: error messages, exposed secrets, malware indicators, forms without CSRF tokens, directory listings. It also reads `robots.txt` and `sitemap.xml` for pages nobody links to. Defaults: 150 pages, 4 links deep, 7 minutes per crawl. The report states which limit stopped it, so you know if there is more. Sub-sites on other hosts (for example `shop.client.com`) are crawled only if they are in scope: add them under "Extra in-scope hosts" (`*.client.com`).
The crawler only does GET requests. It never presses logout, delete, cancel, checkout or pay links, and it never submits a form.

**Test accounts (optional, strongly recommended).** Ask the client for **test accounts**, ideally two with different roles (for example an ordinary user and an admin).
1. In `3_SCAN_WEBSITE.bat` answer `y` to "Did the client give you TEST login accounts?" (or fill in the "Test accounts" box in the dashboard).
2. AEGIS logs in **once** per account (no retries, so nothing gets locked out) and crawls the site as that user.
3. It then checks: session cookie flags, session fixation, whether the session survives logout, whether pages meant for logged-in users are open to anyone, and whether one account can open pages that only the other account was shown (other people's records, admin pages).
4. If the site uses single sign-on or two-step login, log in yourself in a browser with the client's test account, copy the session cookie, and paste it in the "session cookie" box instead.
Passwords stay in memory for that scan only. They are never saved, never in reports, never in the audit log. Use the client's test accounts, never a real customer's.

**Advanced depth** also sends harmless test values to the parameters it found (a quote character, a marker string, an external address) to see whether the page reflects input un-encoded, prints a database error, or redirects anywhere. GET requests only; nothing is written to the site. It needs the approval tick box.

**JavaScript sites (React, Vue, Angular, "single-page" apps).** Ordinary crawling cannot see links that JavaScript builds after the page loads. Tick "Also explore JavaScript-built pages" (command line: `--js-crawl`). AEGIS then opens pages in a real headless browser (Edge or Chrome that is already on the PC; `1_SETUP.bat` installs the small Playwright helper) and records the rendered links, forms and the background API calls the page makes. The browser is read-only by construction: every request is checked against the scope, and any POST/PUT/PATCH/DELETE is blocked and counted in the report, so the site's scripts cannot change client data while AEGIS watches.

**ZAP, signed in.** If you give test accounts and ZAP is installed (Docker), AEGIS logs in once more and hands the session to ZAP, so its spider and passive checks run as that user. ZAP is told never to touch logout, delete, cancel or pay links. The report line for ZAP says "signed in as 'user'" or "NOT signed in (reason)". The session is never written to disk or reports.
**ZAP active attack scan (optional, Advanced only).** Tick "ZAP ACTIVE attack scan" (`--zap-active`). ZAP then submits forms and sends attack payloads to find injection, XSS and more. This can create junk records or trigger e-mails: use it only on a **test or staging copy**, or with the client's written OK for the live site. Take a backup first.

**Safety brake.** If the site answers "slow down" (HTTP 429/503) or stops responding, AEGIS halves its request rate, waits, and stops the crawl after repeated warnings. The report says so.

What this does **not** do: it does not click buttons, fill or submit forms (except the one login), upload files, or test checkout and other business logic; pages that only appear after clicking, typing or scrolling are not found. Those need a human tester. The coverage table in each report says so.

### Reading the Fix list
- **Fix these first** - the top items, ordered by real risk (severity x how certain AEGIS is x whether attackers are exploiting it now).
- Each finding expands to: *what it is* in plain words, *why it matters*, *who fixes it*, *how long*, numbered *steps*, copy-paste **snippets** for your stack (pick Nginx/Apache/IIS/Node/PHP/WordPress/Cloudflare at the top), and *how to check it's fixed*.
- The **Confirmed / Likely / Needs manual check** tag tells you how sure AEGIS is. "Needs manual" means a person must look - AEGIS never pretends.
- Set each item **To do / In progress / Fixed / Accepted risk** and add notes. This is remembered when you re-scan.
- **Client report** gives a plain-language version (no tool logs) to send to the client. **Technical report** is for you.
- **What was tested** shows what ran and what did NOT. A clean result in an untested area says nothing about it. AEGIS never says a site is "secure".

### After you fix things
Run the same assessment again and compare: fixed items disappear; new ones show up.

---
## Part 3 - Check a PC, laptop or server

**This computer (Windows 10/11):** double-click **`windows\4_AUDIT_THIS_PC.bat`** and click **Yes** on the Administrator prompt. In 1-3 minutes you get a report covering:
- Firewall, antivirus state and threat history, BitLocker, Secure Boot, TPM, SMB1, Remote Desktop, UAC, credential protection, accounts and admins, update status, Windows version support status
- **Open ports** (which are reachable from the network/internet, and which program owns each)
- **Live connections** - flags public addresses connected to your admin/database ports, connections on well-known backdoor/botnet/miner ports, programs running from Temp/AppData talking to the internet, many sessions to one address
- Startup items, scheduled tasks, services with unquoted paths, open shares

Add malware checking of a folder (e.g. a website folder): in the dashboard **Computer audit** tab, fill "Also scan this folder", or command line: `.venv\Scripts\aegis host --malware-path C:\inetpub\wwwroot`

**A client's computer or a server** (you can't install AEGIS there):
1. Send the client the **`collectors`** folder (or just `collect_windows.bat` + `collect_windows.ps1`).
2. They double-click `collect_windows.bat` (Linux: `sudo python3 collect_linux.py > host.json`). It is read-only, sends nothing, and writes `HOSTNAME_aegis.json` to their Desktop - they can open it in Notepad to see exactly what was collected.
3. They send you the file. In the dashboard open **Computer audit > Analyse imported report**, or run `aegis host --import file.json --authorised-by "Client" --statement "ref ..."`.

**Linux:** `sudo aegis host --lynis` (installs nothing; uses Lynis/ClamAV if present: `sudo apt install lynis clamav`).

### Known flaws in installed software (CVE matching)
Each audit also checks installed software against public vulnerability databases (needs internet; use `--offline` to skip).
- **Windows:** about 23 common apps are matched (Chrome, Firefox, Edge, 7-Zip, WinRAR, Notepad++, PuTTY, VLC, Git, Python, Node.js, Zoom, TeamViewer, AnyDesk and others) via NVD. Apps not in that list are shown as *not assessed*, never as safe. Matches are tagged **Likely** (name-to-product matching is a best guess), and ones attackers are exploiting are flagged.
- **Linux:** every Debian/Ubuntu/Alpine package is checked via OSV.dev; only advisories that already have a fixed version are listed, so the fix is simply "update".
- **Websites:** server software the site reveals (Apache, nginx, PHP, WordPress, IIS...) is matched too, but only when the version is visible.
- **Speed tip:** NVD allows about one lookup per 6.5 s without a key. Get a free key at https://nvd.nist.gov/developers/request-an-api-key and set it once: `setx NVD_API_KEY yourkey` (then reopen the window). A failed lookup is reported as "NOT checked", never as clean.
- Always confirm a CVE on https://nvd.nist.gov before telling a client.

Limits: this is a point-in-time check. It does not watch behaviour over time (use Wazuh/osquery for that).

---
## Part 4 - Heavy scanners for free on GitHub (no load on your laptop)
1. GitHub repo > **Actions** > **AEGIS assessment (manual)** > **Run workflow**.
2. Enter the client URL, who authorised it, and the reference. Run.
3. When it is green, open the run and download the **report artifact**.
This runs ZAP, Nuclei, Nmap, testssl and the AEGIS checks on GitHub's machines. Signed-in testing, the browser login, Advanced depth and the ZAP active scan are inputs of the same form (Advanced and ZAP active each need their own approval tick; use them only with the client's agreement, ZAP active only on a test copy or with written OK). The test account's password comes from the repository secret `AEGIS_TEST_PASSWORD`. Repo must be **private** for client work.

---
## Part 5 - Staying up to date
- `windows\5_UPDATE_THREAT_INTEL.bat` pulls CISA's list of actively exploited vulnerabilities and refreshes scanner databases. Do this before important assessments.
- GitHub refreshes the exploited-vulnerability list daily on its own (workflow *intel-update*) and writes `docs/NEW_THREATS.md`.
- To get new AEGIS code: `git pull` in the folder (or download the ZIP again), then run `1_SETUP.bat` again.

---
## Part 6 - Quick command reference
Open a command window in the AEGIS folder and prefix with `.venv\Scripts\` (the .bat files do this for you).

| Task | Command |
|---|---|
| Normal scan (crawls the site) | `aegis scan https://client.example --authorised-by "Client" --statement "email 18 Dec ref PT-042"` |
| Bigger crawl | add `--crawl-pages 400 --crawl-depth 6` |
| Home page only | add `--no-crawl` |
| Include sub-sites | add `--include client.example --include "*.client.example"` |
| Signed in as two roles | add `--account user:alice --account admin:bob --accounts-authorised` (asks for each password, hidden; or set env `AEGIS_PASS_USER`, `AEGIS_PASS_ADMIN`) |
| Custom login page / JSON login | add `--login-url https://client.example/login` (and `--login-mode json`) |
| **Login that always works: log in yourself** (CAPTCHA, MFA, SSO, odd forms) | Dashboard: *Login type > I log in myself in a visible Chrome window*, type a short label for Account 1, leave the password empty. CLI: `--account user --accounts-authorised --login-mode manual`. `3_SCAN_WEBSITE.bat` asks too. A real Chrome window opens when the scan reaches the login step: log in as normal, then press the green **AEGIS: I am logged in** button. AEGIS never sees the password; it only takes over that session. Works on your own PC only (not GitHub Actions) |
| Make sure the login really worked | add `--verify-url /api/me --verify-text yourusername`; if that page does not answer 200 with that text, the login is NOT accepted and no signed-in checks run. Dashboard: *Check after login* |
| Site with a self-signed / invalid certificate | signed-in testing refuses by default (so passwords never go to a fake server). Test copies only: `--allow-invalid-tls` |
| Tell AEGIS which boxes to use (when auto-detect fails) | Dashboard: fill *Username box id* and *Password box id*; CLI: `--user-selector '#credential' --pass-selector '#password'`. Right-click the box in Chrome, Inspect, and read its `id=` (use `#` + the id) |
| Login form drawn by JavaScript (React, Next.js, Vue - the page source has no `<form>`) | `--login-mode browser` (a headless browser types the credentials). The default `form` mode switches to the browser by itself when it finds no form. Needs `pip install playwright` (done by `1_SETUP.bat`). In the dashboard: *Login type > Real browser* |
| JavaScript sites | add `--js-crawl` |
| Input probes + rate-limit tests | `--profile advanced --approve-advanced` |
| ZAP active attacks (test copy only) | `--profile advanced --approve-advanced --zap-active` |
| Skip internet lookups | `--offline` |
| Audit this PC | `aegis host` (`--check-updates`, `--malware-path C:\site`, `--lynis` on Linux) |
| Analyse a client's collector file | `aegis host --import HOST_aegis.json --authorised-by "Client" --statement "ref ..."` |
| Scan a folder for malware | `aegis malware-scan C:\inetpub\wwwroot` |
| Re-open / compare reports | `aegis report SCAN_ID --previous OLD_SCAN_ID --format html` |
| Refresh threat intel | `aegis update` |
| Dashboard | `aegis serve` |

Settings: `AEGIS_TOKEN` (dashboard password), `AEGIS_DB` (database; default local SQLite file), `NVD_API_KEY` (faster CVE lookups). Passwords for test accounts are never stored.

---
## Part 7 - Troubleshooting
| Symptom | Fix |
|---|---|
| "Python not found" after install | Close the window, run `1_SETUP.bat` again |
| `aegis` not recognised | Use the `.bat` files; they call `.venv\Scripts\aegis.exe` for you |
| Dashboard says unauthorised | Use the password printed by `2_START_DASHBOARD.bat` (also in `.aegis_token`) |
| Scan says "REFUSED ... outside authorised scope" | The address is not in the scope you entered, or the authorisation expired - this is the safety check working |
| Many tools show "not installed" | Expected. Install what you want, or use Part 4. Reports list what could not be tested |
| Audit shows "not assessed" items | Run `4_AUDIT_THIS_PC.bat` and click Yes on the Administrator prompt |
| Windows warns about the .bat file | Open it in Notepad to read it; right-click > Properties > Unblock |
| Report says "Authenticated testing NOT performed" | Wrong username/password, locked account, or login not recognised. AEGIS tried once and stopped. Check the credentials, give the login page address, or paste a session cookie |
| Login works in the browser but not in AEGIS | The site likely uses MFA/SSO/CAPTCHA: log in yourself, copy the session cookie, paste it in the cookie box |
| "JavaScript crawl NOT performed" | Run `1_SETUP.bat` again (installs the helper) and make sure Edge or Chrome is installed |
| Crawl "STOPPED by page limit" | Raise `--crawl-pages`, or accept: the report states there may be more pages |
| Crawl "stopped so as not to harm the site" | The server asked AEGIS to slow down. Lower max requests/second and retry off-peak |
| ZAP says "NOT signed in" | Only the public part was scanned by ZAP. Check the reason in that line |
| Software CVE check shows "NOT checked" | No internet or NVD busy: re-run, or set `NVD_API_KEY` |
| A listed CVE looks wrong or too old | Matching is by product name: treat as Likely and check on nvd.nist.gov |

---
## Part 8 - What to tell clients about limits
- AEGIS shows what an outsider (and, with test accounts, a logged-in user) can reach. It does not prove a site is secure.
- Business logic (prices, coupons, workflows), MFA flows, file uploads and anything needing human judgement still need manual testing.
- Findings tagged **Likely** or **Needs manual check** must be verified by a person before being reported as fact.
- Active ZAP scanning can create junk data: only on a test copy or with explicit written agreement.

## Legal reminder
Only test systems you own or have written permission to test. Host audits of someone else's computer need their consent too.


## Installing the scanner tools on Windows

Run `windows\6_INSTALL_TOOLS.bat` (or answer Y in `1_SETUP.bat`). It downloads the official Windows builds of Nuclei, Subfinder, httpx, Katana, gau, Gitleaks and Trivy into `tools\bin`, checks each against the checksum file its authors publish (waybackurls has no official Windows build; gau reads the same archive), and installs Nmap with winget. AEGIS finds `tools\bin` by itself. Not native on Windows: Semgrep and testssl.sh (use the GitHub Actions scan or WSL) and OWASP ZAP (Docker Desktop or GitHub Actions). httpx is saved as `httpx-toolkit.exe` so it does not clash with the Python `httpx` command.
