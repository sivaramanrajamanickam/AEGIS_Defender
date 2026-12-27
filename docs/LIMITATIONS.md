# What AEGIS can and cannot assess
* Black-box checks only see what the internet sees. Signed-in testing exists only when the client supplies test accounts (see below); business-logic testing is manual.
* Absence of a finding in an area marked partial / not run / not assessed means nothing about that area.
* "confirmed" = AEGIS directly observed it. Nuclei/Trivy results are "likely"; ZAP/Semgrep are "needs manual" until a human verifies.
* Insider-threat, malware and file-integrity analysis require host access and agents (Wazuh/osquery) and are not implemented.
* Legacy-TLS probing depends on the local OpenSSL build; if it cannot test, the check says so and defers to testssl.sh.
* The Actions workflow and `install_tools.sh` pull `@latest` tools; pin versions for reproducible audits.
* ZAP, Nuclei, Nmap, Subfinder, testssl, Trivy, Semgrep and Gitleaks adapters have parser tests on format samples; they were not run
  against the live binaries in the development sandbox (no network/tools there). First live run happens in the GitHub Actions job.


## v0.2 additions - honest limits
- Host audit is a point-in-time read of settings and connections. A connection list shows who is connected NOW; it cannot prove nobody was connected earlier or that data was not copied. Check firewall/router/server logs for history.
- "Suspicious" connections and ports are heuristics (well-known backdoor/botnet ports, programs in user-writable folders). They are `needs_manual`: some legitimate apps match.
- Windows end-of-support table is hand-maintained (`aegis/host/win_eol.json`, verified 2026-12-20). Windows 10 Extended Security Updates enrolment is not detectable.
- Web/host malware detection is signature + heuristic. A clean result does not prove clean; use ClamAV and file-integrity comparison too. AEGIS skips only its own program files, recognised by their fingerprint.
- API exposure checks use a curated path list plus crawled endpoints; they cannot judge business intent and test authorisation between users only through the signed-in crawl comparison (needs test accounts); API-level BOLA fuzzing (Schemathesis) is not integrated.
- Rate-limit test sends one burst of 30 requests and 8 failed logins; a CDN may behave differently at higher volume.
- Cloud: guessed bucket names are off unless you set `probe_cloud_names` (a guessed name may belong to someone else). No cloud-account configuration audit yet.
- The Windows collector and .bat files are verified on GitHub's Windows runner (host-live workflow), not on every Windows edition/locale.
- **Crawler:** follows links in the HTML only (no JavaScript rendering), GET only, within page/depth/time limits that are printed in the report. Pages reachable only through forms, search boxes, JavaScript routing or a multi-step flow are not found. Links that look state-changing (logout, delete, cancel, pay) are deliberately not followed, so those pages are not assessed either.
- **Signed-in testing:** needs working client-supplied accounts. One login attempt per account; a wrong password stops it and the report says "NOT performed". Access-control results compare what each account can fetch against what it was linked to: they are `likely`, and a human must confirm (a page may be shared on purpose). Two accounts are needed for any user-versus-user or user-versus-admin comparison. It does not submit forms, change data, test business logic, MFA flows, or CAPTCHA-protected logins.
- **Input probes (advanced):** GET parameters, POST forms and JSON fields get harmless marker values. Blind SQL injection, stored input (save, then look again), second-order effects, uploads and object decoders are tested only in the advanced profile, and anything that saves or uploads only with write approval on a target the manifest calls `"disposable": true`. Never use those on a live system.
- **Browser pass (`--js-crawl`):** reads only. It does not log in by itself, fill forms, or click buttons; it follows links that JavaScript renders and records GET background calls. Pages that need user interaction (clicks, scrolling, typing) to appear are not found. Needs Edge/Chrome plus the Playwright helper; if missing the report says "NOT performed".
- **ZAP signed in:** relies on the session cookie/header AEGIS obtained. Sites that rotate the session on every request, bind it to a browser fingerprint, or require MFA at each step may drop ZAP back to anonymous; check the ZAP detail line and the server's own logs. ZAP active mode is intrusive by nature and is never used unless explicitly approved.


## Browser login
- Browser login handles one username + password form. It does not handle CAPTCHA, MFA/OTP, SSO redirects (Google/Microsoft sign-in) or logins split over several pages: for those give a session cookie from a manual test login.
- One attempt per account; a wrong password is never retried.
- It judges success from the form disappearing plus a new session cookie or stored token. If a site behaves differently AEGIS reports 'not confirmed' and runs no signed-in checks, rather than guessing.
- Verified against a local JavaScript test app in CI; not verified against every real framework.

## Manual (visible browser) login
- Needs a screen: run AEGIS on your own computer. It cannot run on GitHub Actions or a headless server (AEGIS says so and continues without signed-in checks).
- The login window waits 10 minutes for the green button. Closing the window or leaving the client's site before pressing it means no signed-in session.
- Only cookies and storage of in-scope hosts are taken over; SSO sites visited during login (Google, Microsoft) are not scanned and their cookies are discarded.

## Scope guard
- Names are checked against private/non-public addresses when they are resolved (DNS-rebinding and cloud-metadata protection), and again on every redirect. A name whose answer changes between the check and the connection is a residual risk: for a hosted deployment also restrict outbound traffic at the firewall.


## What AEGIS can and cannot detect for access control (IDOR / BOLA and related)

| Issue | Detected? | How / why not |
|---|---|---|
| IDOR / BOLA on read requests (change `/api/students/12` to `13`) | **Candidates (needs_manual)** | Signed in as one account, AEGIS asks for the neighbouring id with the same session. It cannot know who is *meant* to see a record, so a human confirms. Answers that look like a single-page-app catch-all or the same page for any id are ignored. |
| Role/function access between accounts, on pages | Yes (needs 2 accounts) | `cross_account` comparison. |
| Role/function access between accounts, on API endpoints | Yes (needs 2 accounts) | Replays the API calls account A's pages made, using account B's session. |
| API answers with no login | Yes | Replays signed-in API calls with no cookie/token; confirmed when the same data comes back. |
| Weak or forgeable JWT (no expiry, secrets in claims, `alg: none`) | Yes | Passive token analysis; the unsigned-token test needs the advanced profile + approval and one GET. |
| Same checks for POST/PUT/PATCH/DELETE (changing or deleting someone else's data) | **Yes, in the controlled mode only** | Needs advanced profile + approval + a manifest of disposable test records (see LAB_AND_TESTING.md). Only the records you name are touched; otherwise AEGIS sends no state-changing requests. |
| Mass assignment | Yes (controlled mode) | Profile update with a protected field, verified by re-read, then restored. |
| Business-logic abuse, price/quantity tampering | No | Manual testing. |
| CSRF | Indicators + server-side proof (controlled mode) | A write sent with only the cookie and a foreign Origin; severity lowered when the cookie is SameSite Lax/Strict. |
| Account enumeration | Yes (controlled mode) | Two failed logins compared. |
| OAuth / SAML / MFA flaws, password-reset flaws | No | Manual testing. |
| GraphQL authorisation | Only for queries listed in the manifest | Listed queries are replayed per identity. |
| DOM-XSS / reflected XSS runtime proof | Yes (advanced + JS crawl) | Marker payload executed in a real browser. |
| SSRF | Yes (controlled mode, call-back on this computer) | Remote targets need an external call-back service. |
| Hidden parameters | Partly | About 40 common names are asked in one request per page; a page that reacts is asked name by name. Unusual names are not found. |
| Stored XSS, file upload | Yes, disposable targets only | A marker is saved and every page is read again, also as other users. |
| WebSocket | Partly | Sign-in and origin of the connection are tested on addresses the site names; messages are not. |

A clean result never proves a site has no access-control flaw.


## CISA known exploited vulnerabilities (KEV)
- **The test server (`python -m bench.kev_lab`) is a simulation.** For every entry it builds the record of a computer that has the flaw and one that is repaired. The versions come from the same public data as the rules, so it proves that AEGIS recognises an entry when product and version are known. No attack runs and no real program is installed there.
- **Real programs (`python -m bench.kev_real`)** exist only for the entries that have a public container; results are in `docs/KEV_REAL_SOFTWARE.md`. Most of the list is Windows, phones, routers and firewalls, for which no free copy exists.
- A website or network scan sees only what a machine shows. For most entries AEGIS needs the computer audit (`aegis host`) or a software list (`aegis kev-check`).
- 33 entries have no safe version in the public records. AEGIS names them and says a person must decide.
- Products that hide their version are named with the entries to compare (`needs_manual`). That is a task, not a detection.
- Linux distributions repair flaws without raising the version number. Such matches are marked `needs_manual`.
- The Log4Shell call-back works only when the target can reach the computer that runs AEGIS (same machine). Elsewhere only the version check and the public tests apply.
- Some public tests ask an outside call-back service (the one Nuclei uses). If the network blocks it, those tests stay silent and are not proof of safety.

## Visitor view
- One look proves little. Bad adverts are shown to some visitors, in some countries, at some hours. Repeat it and use `--remember`.
- A script from another site is listed, not accused. AEGIS warns only when something happened (a redirect, a hidden layer, copied typing), when a file differs from its maker's original, or when a reputation service refuses the name.
- It cannot see a visitor's own router, own DNS settings or infected computer. It compares DNS answers from its own place only.
- Reputation comes from public filtering DNS services. New bad domains are missing there for hours or days, and "not listed" does not mean safe.
- A stolen administrator account leaves no trace that a visitor can see until the pages change.

## Pages that nothing links to
Without the source code AEGIS finds only what is linked, named in scripts, described in an API document or offered by an error message. It does not guess hundreds of addresses. Give `--repo` and it reads the addresses from the source.
- **Tests that change a target** (upload a file, change a setting, run a command) never run on an ordinary site, not even in the advanced profile. They need the writing approval and a manifest with `"disposable": true`. The flaws that only such a test can prove are then found by version, or not at all.
- **Addresses that change data by their name** (`/api/.../removeStaff`, `resetMarks`) are not called at all on an ordinary site, not even with a plain read request. The report lists them, and somebody has to check in the source code that each one asks for a login. AEGIS goes by the name: an address with a harmless name that changes data on a plain visit cannot be recognised. Every request of AEGIS's own checks is kept in the report (`request_log`); the outside tools keep their own records.
- **Source code check** (`aegis code-check`): AEGIS reads the program and does not run it. It understands Next.js (`pages/api`, `app/.../route`), Express, Flask, FastAPI and plain PHP. Laravel, Django, Rails, Spring and Next.js server actions are named as not checked. A login check inside an outside package is "unclear", never "safe". A check that covers only one method of a shared handler can be judged too kindly.
- **Log check** (`aegis log-check`): a log never holds what was typed into a form, and an intruder may have deleted lines. Browser names can be faked. No sign found is no proof that nobody was inside.
- **File check** (`aegis file-check`): signs and known fingerprints, no reverse engineering and no trial run. New malware is known to nobody.
- **Changed files** (`aegis watch-files`): says that a file changed, not who did it. It is only as good as the first look: start it on a clean copy.
- **Open ports and known flaws**: AEGIS compares the version that a service tells. A service can hide it or tell a wrong one. Ports without a version are listed by name in the tool result, and nothing is claimed about them. Linux distributions repair flaws without raising the number, so such matches are marked `needs_manual`.
- **Public attack code** (`aegis/exploits.py`): only flaws with a CVE number are in the list, about 29,000. No entry does not mean that no attack exists. The plain explanation is chosen by the words of the title and can be too simple. AEGIS never downloads or starts an exploit, so it does not prove that one works on your server.
- **Leak search** (`aegis/leaks.py`): it sees only what the public services have stored, and they are sometimes down; then the report says NOT CHECKED. Search engines, public program code and leaked e-mail lists must be searched by hand. File names in archives are not printed because they can contain names of people.
- **Gobuster**: about 270 names. A site that answers every made-up address with a different page is reported as INCONCLUSIVE.
- **sqlmap and XSStrike**: only addresses with a parameter that the crawl found, reading requests only, no forms that save data. XSStrike compares text and opens no browser, and it gets four minutes for each address.
