# AEGIS - What each check does and how to explain it to a client

| Area | What AEGIS looks at | Typical client wording |
|---|---|---|
| Security headers, cookies, HTTPS, TLS, CORS, exposed files, methods, GraphQL | Built-in checks | "The site is missing seatbelts that every browser supports." |
| **API exposure** | Anonymous access to common API/data paths, open Elasticsearch, public metrics/debug pages, WordPress user list, API responses holding sensitive fields (values are never stored), verbose errors, weak JWTs | "Anyone on the internet can download X without logging in." |
| **Rate limiting** (Advanced only) | 30 quick requests; 8 failed logins with a made-up user (no real account is touched) | "An attacker can guess passwords all day without being slowed." |
| **Malware indicators** | Skimmers, miners, hidden iframes, SEO spam, packed code in served pages; webshells/backdoors on disk via `aegis malware-scan` or `aegis host --malware-path`; ClamAV if installed | "Code on the site is doing things the owner didn't put there." Treat as an incident. |
| **Cloud** | Public storage buckets referenced by the site; dangling DNS (subdomain takeover); guessed bucket names only if you opt in; account audit needs Prowler + read-only credentials (not yet integrated) | "A forgotten address still points to a service anyone can claim." |
| **Computer audit** | See SETUP_GUIDE Part 3 | "Your laptop's front door and windows." |

Confidence tags: **Confirmed** = AEGIS observed it directly. **Likely** = strong signal, verify. **Needs manual check** = a person must judge. Items that could not be read (for example BitLocker without Administrator rights) are listed as *not assessed*, never as weaknesses.

Commands: `aegis scan`, `aegis host`, `aegis malware-scan PATH`, `aegis report`, `aegis update`, `aegis serve`, `aegis tools`.
