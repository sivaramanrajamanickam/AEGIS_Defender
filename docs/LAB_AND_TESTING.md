# Sample lab, controlled write testing and measured detection

## 1. The sample lab (practice target with invented data)
`aegis lab --mode vulnerable` (or `windows\7_SAMPLE_LAB.bat`) starts a small "school records" web app on http://127.0.0.1:8099 with **invented** users, pupils and documents:

| User | Password (invented) | Role |
|---|---|---|
| alice | Alice-Demo-1! | teacher, owns documents 1-3 |
| bob | Bob-Demo-2! | teacher, owns documents 4-6 |
| admin | Admin-Demo-3! | administrator, owns documents 7-8 |

The data lives in memory (`aegis/lab/seed.json`); `POST /__lab/reset` restores it. It listens on 127.0.0.1 only. It is vulnerable on purpose: never put it on a network.
`--mode secure` is the same app with every flaw fixed: AEGIS must report none of them.

**Answer key (vulnerable mode):** read/write/delete other users' documents (REST, GraphQL, file download), admin API open to normal users, `role` accepted on profile update (mass assignment), cookie writes accepted from a foreign Origin (CSRF), unsigned JWT accepted, tokens never expire, "no such user" vs "wrong password" (account enumeration), server fetches any URL (SSRF), reflected XSS and DOM-XSS, open redirect, public OpenAPI file, GraphQL introspection, single-page-app catch-all (must NOT be reported).

## 2. Measuring AEGIS: `aegis selftest`
Runs AEGIS (advanced profile, three accounts, write tests) against both modes and prints, per planted flaw, FOUND/MISSED and whether the fixed app produced a false alarm. The same check runs in the automated tests (`tests/test_lab.py`) on every push. Current result: **10 of 10 planted flaw groups found, 0 false alarms**. This proves the categories work on this app only; it says nothing about the coverage of a real site.

## 3. Controlled write testing (Mode B)
Normal scans send only GET requests. State-changing tests run only when ALL of these hold: profile **advanced** with the approval box, the **write-test approval** (dashboard box / `--approve-write-tests`), two or more test accounts, and a **manifest** that says `"disposable": true`.

Manifest (JSON; example: `examples/lab_manifest.json`):
```json
{ "disposable": true, "allow_delete": false,
  "identities": ["alice", "bob", "admin"], "privileged": ["admin"],
  "reset": {"method": "POST", "url": "/__lab/reset"},
  "public_paths": ["/api/open/news"],
  "resources": [{"name": "alice-doc", "owner": "alice", "read": "/api/documents/1",
                 "write": {"method": "PUT", "url": "/api/documents/1", "json": {"title": "x"}, "field": "title"}}],
  "profile": {"identity": "alice", "read": "/api/me", "write": {"method": "PATCH", "url": "/api/me"}, "safe_field": "nickname", "privileged": {"role": "admin"}},
  "csrf": {"resource": "alice-doc"}, "enumeration": {"url": "/api/login", "known_user": "alice"},
  "ssrf": {"identity": "alice", "request": {"method": "POST", "url": "/api/fetch"}, "field": "url"} }
```
What happens, per resource: every identity (and an anonymous visitor) reads it and the answer is compared with the stated owner (**ground truth**, so a mismatch is `confirmed`); non-owners try to change it with a harmless marker (`AEGIS-TEST-xxxx`) and the OWNER re-reads to prove it; the owner's value is restored afterwards; deletes run last and only with `allow_delete`. Without the write approval only the read matrix runs. Evidence kept: identity, method, URL, status, size. **Bodies, tokens and cookies are never stored.**

SSRF uses a listener on the computer running AEGIS, so it proves something only when the target can reach that computer (lab, LAN, staging on the same network).

## 4. Browser-proven XSS
With the advanced profile and JavaScript crawl on, AEGIS loads crawled pages in a real browser with a harmless marker in the URL fragment and in each query parameter and checks whether it ran (reflected and DOM-based XSS). GET only.

## 5. What is still NOT covered
Stored XSS and XSS behind forms, file upload, business-logic abuse, OAuth/SAML/MFA flaws, WebSocket, GraphQL field-level authorisation beyond the queries you list in the manifest, race conditions. The "visible Chrome" manual login is **UNTESTED LIVE**: try it once on a staging site with a throw-away account, then check the report contains no cookie or token.
