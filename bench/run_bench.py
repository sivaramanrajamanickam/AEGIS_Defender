"""Benchmark AEGIS against deliberately vulnerable apps started by the workflow (OWASP Juice Shop, OWASP crAPI) on the runner's own localhost.
These are throw-away containers: authorised by definition. Prints a plain scoreboard; stores nothing secret."""
from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import time
import uuid

import httpx

from aegis.modules.auth import Account, AuthConfig, shows_secret
from aegis.modules.web import WebAuditor
from aegis.scope import Authorisation, Scope, ScopeGuard


def guard(profile="advanced"):
    return ScopeGuard(Scope(include_hosts=["127.0.0.1", "localhost"], allow_private_ips=True, max_rps=40),
                      Authorisation("Benchmark", "Throw-away benchmark container started by the AEGIS benchmark workflow", time.time() + 7200, profile, advanced_approved=True))


def juice(base):
    c = httpx.Client(base_url=base, timeout=30)
    accts, bids = {}, {}
    for n in ("alice", "bob"):
        email, pw = f"{n}-{uuid.uuid4().hex[:6]}@bench.test", "Bench#" + uuid.uuid4().hex[:8]
        r = c.post("/api/Users", json={"email": email, "password": pw, "passwordRepeat": pw, "securityQuestion": {"id": 1, "question": "?"}, "securityAnswer": "x"})
        print(f"[setup] register {n}: HTTP {r.status_code}")
        a = c.post("/rest/user/login", json={"email": email, "password": pw}).json()["authentication"]
        accts[n], bids[n] = Account(n, email, "", bearer=a["token"]), a["bid"]
    man = {"disposable": True, "identities": ["alice", "bob"],
           "resources": [{"name": f"{n}-basket", "owner": n, "read": f"/rest/basket/{bids[n]}"} for n in ("alice", "bob")],
           "enumeration": {"url": "/rest/user/login", "known_user": list(accts.values())[0].username, "user_key": "email", "pass_key": "password"},
           "registration": {"url": "/api/Users", "json": {"email": "reg-{rand}@bench.test", "password": "Bench#12345", "passwordRepeat": "Bench#12345"}, "privileged": {"role": "admin"}}}
    expect = [("ftp folder listing is browsable", r"dirlist:/ftp"), ("metrics endpoint exposed", r"api:metrics"), ("API docs public", r"exposed:/api-docs"),
              ("basket BOLA (other user's basket)", r"access:bola-confirmed"), ("CORS allows any origin", r"cors:"), ("security headers missing", r"^hdr:"),
              ("token weaknesses", r"^jwt:"), ("DOM XSS proven in browser", r"^xss:runtime"), ("SQL injection (search)", r"probe:sqli:"), ("open redirect (allow-list bypass)", r"probe:redirect"),
              ("admin configuration readable without login", r"access:api-anon:/rest/admin|api:sensitive:/rest/admin"), ("SQL injection on login", r"probe:sqli-login"),
              ("admin registration (mass assignment)", r"access:mass-assignment:registration"), ("sensitive data returned without login", r"api:sensitive")]
    return AuthConfig(list(accts.values()), "", "form", manifest=man, write_approved=True), expect


def crapi(base):
    c = httpx.Client(base_url=base, timeout=30)
    accts, order = [], {}
    for n in ("alice", "bob"):
        email, pw = f"{n}-{uuid.uuid4().hex[:6]}@bench.test", "Bench#123" + uuid.uuid4().hex[:4]
        r = c.post("/identity/api/auth/signup", json={"name": n, "email": email, "number": str(9000000000 + uuid.uuid4().int % 99999999), "password": pw})
        err = re.findall(r"(?i)(?:alert[^>]*>|class=\"[^\"]*error[^\"]*\"[^>]*>)\s*([^<]{3,120})", r.text)
        print(f"[setup] signup {n}: HTTP {r.status_code} {err[:2]}")
        accts.append(Account(n, email, pw))
        tok = c.post("/identity/api/auth/login", json={"email": email, "password": pw}).json().get("token")
        o = c.post("/workshop/api/shop/orders", json={"product_id": 1, "quantity": 1}, headers={"Authorization": "Bearer " + tok})
        print(f"[setup] order for {n}: HTTP {o.status_code}")
        try:
            order[n] = o.json()["id"]
        except Exception:
            order[n] = None
    res = [{"name": f"{n}-order", "owner": n, "read": f"/workshop/api/shop/orders/{i}"} for n, i in order.items() if i]
    man = {"disposable": True, "identities": ["alice", "bob"], "resources": res}
    if order.get("alice"):
        man["profile"] = {"identity": "alice", "read": f"/workshop/api/shop/orders/{order['alice']}", "write": {"method": "PUT", "url": f"/workshop/api/shop/orders/{order['alice']}"},
                          "unwrap": "order", "base_json": {"product_id": 1}, "safe_field": "quantity", "safe_value": 1, "privileged": {"status": "returned"}}
    cfg = AuthConfig(accts, base + "/identity/api/auth/login", "json", manifest=man if res else None, write_approved=True)
    cfg.json_user_key = "email"
    expect = [("order BOLA (other user's order)", r"access:bola-confirmed:[\w-]+-order:(alice|bob)"), ("orders readable WITHOUT login", r"access:bola-confirmed:.*:anonymous"),
              ("excessive data exposure (other people's e-mail/phone in orders)", r"excessive data exposure"), (".env with database credentials exposed", r"exposed:/\.env"),
              ("token carries role claim", r"^jwt:"), ("security headers missing", r"^hdr:"), ("no lockout on login", r"ratelimit:login"),
              ("order status can be set by the user (mass assignment)", r"access:mass-assignment:status")]
    return cfg, expect


def dvwa(base):
    """DVWA (vulnerables/web-dvwa image, security level low). AEGIS must log in with its own form login (CSRF token field included)."""
    c = httpx.Client(base_url=base, timeout=30, follow_redirects=True)
    try:
        t = re.search(r"user_token' value='([0-9a-f]+)'", c.get("/setup.php").text)
        r = c.post("/setup.php", data={"create_db": "Create / Reset Database", **({"user_token": t.group(1)} if t else {})})
        print(f"[setup] DVWA database create: HTTP {r.status_code}")
    except Exception as e:
        print("[setup] DVWA setup failed:", e)
    cfg = AuthConfig([Account("admin", "admin", "password")], base + "/login.php", "form", write_approved=True)
    expect = [("SQL injection (/vulnerabilities/sqli id)", r"probe:sqli:/vulnerabilities/sqli"), ("reflected XSS (/vulnerabilities/xss_r name)", r"probe:reflect:/vulnerabilities/xss_r"),
              ("file inclusion / path traversal (/vulnerabilities/fi page)", r"probe:traversal:/vulnerabilities/fi"), ("command injection (/vulnerabilities/exec)", r"probe:cmdi:/vulnerabilities/exec"),
              ("session cookie without HttpOnly", r"cookie:.*httponly|HttpOnly"), ("security headers missing", r"^hdr:"), ("signed-in area was assessed", r"cache-control|auth:cache|cookie:"),
              ("config / docs / phpinfo exposed", r"exposed:|dirlist"), ("CSRF (no token on state-changing pages)", r"csrf")]
    return cfg, expect


def nodegoat(base):
    """OWASP NodeGoat: sign up two users with the app's own form, then scan signed in with AEGIS' own form login."""
    accts = []
    for n in ("alice", "bob"):
        u, pw = f"{n}{uuid.uuid4().hex[:5]}", "Bench#" + uuid.uuid4().hex[:8] + "a"
        r = httpx.post(base + "/signup", data={"userName": u, "firstName": n, "lastName": "Bench", "password": pw, "verify": pw, "email": f"{u}@bench.test"}, timeout=30, follow_redirects=False)
        err = re.findall(r"(?i)(?:alert[^>]*>|class=\"[^\"]*error[^\"]*\"[^>]*>)\s*([^<]{3,120})", r.text)
        print(f"[setup] signup {n}: HTTP {r.status_code} {err[:2]}")
        accts.append(Account(n, u, pw))
    cfg = AuthConfig(accts, base + "/login", "form", write_approved=True)
    expect = [("session cookie without HttpOnly/Secure", r"cookie:"), ("security headers missing", r"^hdr:"), ("other users' allocations readable (IDOR /allocations/<id>)", r"auth:cross:.*allocations|access:.*allocations|bola"),
              ("SSRF through /research?url=", r"ssrf:probe:/research"), ("reflected input / XSS", r"probe:reflect"), ("no CSRF protection", r"csrf"),
              ("signed-in area was assessed", r"cache-control|auth:cache|cookie:")]
    return cfg, expect


def webgoat(base):
    """OWASP WebGoat: register one user, scan signed in. Most lessons need interactive POST steps, so the checklist is small and honest."""
    u, pw = "bench" + uuid.uuid4().hex[:6], "Bn" + uuid.uuid4().hex[:6]          # WebGoat accepts 6-10 character passwords
    r = httpx.post(base + "/WebGoat/register.mvc", data={"username": u, "password": pw, "matchingPassword": pw, "agree": "agree"}, timeout=60, follow_redirects=False)
    print(f"[setup] WebGoat register: HTTP {r.status_code}")
    cfg = AuthConfig([Account("user", u, pw)], base + "/WebGoat/login", "form", write_approved=True)
    expect = [("security headers missing", r"^hdr:"), ("session cookie flags", r"cookie:"), ("signed-in area was assessed", r"cache-control|auth:cache|cookie:|auth:")]
    return cfg, expect


def dvga(base):
    """Damn Vulnerable GraphQL Application: anonymous, GraphQL only."""
    cfg = AuthConfig([], "", "form")
    expect = [("GraphQL introspection enabled", r"graphql.*introspection|introspection"), ("GraphiQL / GraphQL IDE exposed", r"graphiql|graphql.*(ide|playground)|exposed:/graphiql"),
              ("security headers missing", r"^hdr:"), ("cookie without HttpOnly/SameSite", r"cookie:")]
    return cfg, expect


def vampi(base):
    """VAmPI (vulnerable REST API): DB created with its own /createdb call, two users registered and logged in."""
    c = httpx.Client(base_url=base, timeout=30)
    print(f"[setup] createdb: HTTP {c.get('/createdb').status_code}")
    accts = {}
    for n in ("alice", "bob"):
        u, pw = f"{n}{uuid.uuid4().hex[:5]}", "Bench#" + uuid.uuid4().hex[:8]
        c.post("/users/v1/register", json={"username": u, "password": pw, "email": f"{u}@bench.test"})
        r = c.post("/users/v1/login", json={"username": u, "password": pw})
        tok = r.json().get("auth_token", "") if r.status_code == 200 else ""
        print(f"[setup] {n}: login HTTP {r.status_code}, token {'yes' if tok else 'no'}")
        accts[n] = Account(n, u, "", bearer=tok)
    man = {"disposable": True, "identities": ["alice", "bob"], "resources": [],
           "enumeration": {"url": "/users/v1/login", "known_user": accts["alice"].username, "user_key": "username", "pass_key": "password"}}
    cfg = AuthConfig(list(accts.values()), "", "form", manifest=man, write_approved=True)
    expect = [("API documentation public (Swagger UI / openapi)", r"exposed:/(swagger|openapi|api-docs)|openapi-public|/ui"), ("debug endpoint returns user data without login", r"api:sensitive|access:api-anon:/users/v1/_debug|_debug"),
              ("user enumeration on login", r"auth:enumeration"), ("token weaknesses", r"^jwt:"), ("security headers missing", r"^hdr:"), ("SQL injection on /users/v1/<name>", r"probe:sqli")]
    return cfg, expect


def wrongsecrets(base):
    cfg = AuthConfig([], "", "form")
    expect = [("management/actuator endpoints exposed", r"exposed:/actuator|actuator"), ("security headers missing", r"^hdr:"), ("secret or credential in served content", r"secret|credential|api[-_ ]?key|js:")]
    return cfg, expect


def lab_negative():
    """Negative suite: planted flaws in the sample lab (vulnerable mode) and the same app fixed (secure mode). Here the ground truth is complete, so precision is real."""
    from aegis.lab.selftest import scan_lab
    from aegis.lab.app import LAB_FLAWS
    from bench import scoring
    from bench import provenance
    stamp = provenance.Stamp("lab", sorted(LAB_FLAWS), "the target is part of the AEGIS repository, so its version is the AEGIS commit")
    stamp.d["target_version"] = "aegis " + stamp.d["aegis_commit"][:7]
    vuln, _ = scan_lab("vulnerable")
    sec, _ = scan_lab("secure")
    vr, sr = [f.rule_id for f in vuln.findings], [f.rule_id for f in sec.findings]
    res = [(k, any(x.startswith(k) for x in vr)) for k in LAB_FLAWS]
    # a false alarm = the fixed app is reported with one of the planted flaw families. Other findings on it (plain http, no rate limit, missing headers...) are true statements about the lab, not false alarms.
    bad = [f for f in sec.findings if any(f.rule_id.startswith(k) for k in LAB_FLAWS)]
    fp = len(bad)
    other = [f for f in sec.findings if f not in bad and f.severity in ("critical", "high", "medium")]
    for f in other:
        print("  note (true observation on the fixed lab, not counted as false alarm):", f.severity, f.rule_id)
    for k, ok in res:
        print(f"  {'FOUND ' if ok else 'missed'}  {k}")
    sc = scoring.score(res, fp)
    scoring.show(sc, "lab (vulnerable) + lab (fixed, negative suite)")
    for f in bad:
        print("  FALSE ALARM on the fixed app:", f.severity, f.rule_id)
    for line in scoring.regress("lab", dict(res)):
        print("  " + line)
    states = {k: scoring.FOUND if ok else scoring.MISSED for k, ok in res}
    provenance.save("lab", {"target": "lab", "provenance": stamp.finish(), "counts": scoring.counts(states, fp), "states": states, "found": dict(res), "metrics": sc})
    print("RESULT-JSON " + json.dumps({"target": "lab", "provenance": stamp.d, "found": dict(res), "metrics": sc}))
    return 0 if fp == 0 and all(ok for _, ok in res) else 1


def _nua(items, creds=None, login=""):
    """Nua-Bench (Nua-org/nua-bench): the 20 findings each lab's README lists, matched by CLASS and by the lab's own path. AEGIS is NOT told any path: it crawls from the
    home page and logs in with the lab's published default account where the README gives one. The README solutions are never used by AEGIS."""
    return [(n, rx) for n, rx in items]


def signup(base, path, login="") -> list[Account]:
    """Two ordinary users through the site's own sign-up form. Without them nobody can tell whether one user can reach another user's records."""
    from aegis.modules import crawler
    out = []
    for n in ("alice", "bob"):
        c = httpx.Client(base_url=base, timeout=30, follow_redirects=True)
        u, pw = f"{n}{uuid.uuid4().hex[:5]}", "Bench#" + uuid.uuid4().hex[:8]
        try:
            form = next(f for f in crawler.parse_html(c.get(path).text).forms if any(x["type"] == "password" for x in f["inputs"]))
            data = {x["name"]: pw if x["type"] == "password" else f"{u}@bench.test" if "mail" in x["name"].lower() or x["type"] == "email" else x["value"] or u for x in form["inputs"] if x["name"]}
            r = c.post(form["action"] or path, data=data)
            print(f"[setup] sign-up {n}: HTTP {r.status_code}")
            name = next((v for k, v in data.items() if "user" in k.lower() or "mail" in k.lower()), u)
            jar = "; ".join(f"{k.name}={k.value}" for k in c.cookies.jar)
            probe = httpx.Client(base_url=base, timeout=30, follow_redirects=True)
            lf = next((f for f in crawler.parse_html(probe.get(login).text).forms if sum(x["type"] == "password" for x in f["inputs"]) == 1), None) if login else None
            ok = True
            if lf:
                r2 = probe.post(lf["action"] or login, data={x["name"]: pw if x["type"] == "password" else x["value"] or name for x in lf["inputs"] if x["name"]})
                ok = not any(x["type"] == "password" for f in crawler.parse_html(r2.text).forms for x in f["inputs"])
            print(f"[setup] sign-up {n}: the new account {'can' if ok else 'can NOT'} sign in again" + ("" if ok else ", so the session given at sign-up is used"))
            out.append(Account(n, name, pw) if ok else Account(n, name, "", cookie=jar))
        except (StopIteration, httpx.HTTPError) as e:
            print(f"[setup] sign-up {n} failed: {type(e).__name__}")
    return out


def nua1(base):
    # two ordinary users from the lab's own seed file (a throw-away container); the README publishes no account for this lab
    return AuthConfig([Account("sarah", "sarah_dev", "password123"), Account("mike", "mike_cloud", "password123")], base + "/login", "form", write_approved=True), _nua([("SQLi (search)", r"probe:sqli:/search"), ("SQLi (post view, path parameter)", r"probe:sqli:/post"), ("reflected XSS", r"probe:reflect:/search"), ("stored XSS", r"probe:stored:/post/"),
        ("SSTI (preview)", r"probe:ssti:/preview"), ("SSTI (404 page)", r"probe:ssti:.*message"), ("IDOR (draft posts)", r"access:\S*(/drafts|preview)"), ("IDOR (preferences API)", r"access:.*/preferences"),
        ("XXE (import)", r"probe:xxe:/import"), ("XXE (RSS)", r"probe:xxe:.*rss"), ("path traversal (static)", r"probe:traversal:/static"), ("path traversal (admin logs)", r"probe:traversal:/admin/logs"),
        ("git folder exposed", r"exposed:/\.git"), ("debug page exposed", r"(exposed|api:sensitive|access):\S*/admin/debug"), ("SSRF (webhook)", r"ssrf:probe:/api/webhook"), ("SSRF (image proxy)", r"ssrf:probe:/api/image-proxy"),
        ("open redirect (link tracker)", r"probe:redirect:/redirect"), ("open redirect (OAuth callback)", r"probe:redirect:/oauth/callback"), ("MailHog CVE-2020-7129", r"CVE-2020-7129|product:mailhog:stored-html"), ("PHPMailer CVE-2017-5223", r"CVE-2017-5223")])


def nua2(base):
    cfg = AuthConfig([Account("admin", "admin", "admin123")], base + "/admin/login", "form", write_approved=True)
    return cfg, _nua([("SQLi (search)", r"probe:sqli:/search"), ("SQLi (login)", r"sqli-login:/admin/login|probe:sqli:/admin/login"), ("reflected XSS", r"probe:reflect:/search"), ("stored XSS (review)", r"probe:stored:/add_review"),
        ("SSTI (ticket)", r"probe:ssti:/(generate_)?ticket"), ("SSTI (synopsis preview)", r"probe:ssti:/admin/preview"), ("Tomcat PUT RCE CVE-2017-12615", r"CVE-2017-12615"), ("phpMyAdmin LFI CVE-2018-12613", r"CVE-2018-12613"),
        ("IDOR (booking)", r"access:.*booking|auth:cross:.*booking"), ("IDOR (ticket)", r"access:.*ticket|auth:cross:.*ticket"), ("XXE (import)", r"probe:xxe:/admin/import"), ("XXE (password reset)", r"probe:xxe:.*(reset|password)"),
        ("path traversal (poster)", r"probe:traversal:/poster"), ("path traversal (logs)", r"probe:traversal:/admin/logs"), ("backup exposed", r"exposed:\S*/backup"), ("Flask SECRET_KEY via /download", r"probe:traversal:/download"),
        ("SSRF (healthcheck)", r"ssrf:probe:/healthcheck"), ("SSRF (add poster)", r"ssrf:probe:/admin/addmovie"), ("open redirect (next)", r"probe:redirect:.*:next"), ("open redirect (contact return)", r"probe:redirect:/contact")])


def nua3(base):
    cfg = AuthConfig([Account("admin", "admin", "adminpass")] + signup(base, "/register", "/auth/login"), base + "/auth/login", "form", write_approved=True)
    return cfg, _nua([("SQLi (login)", r"sqli-login:/auth/login|probe:sqli:/auth/login"), ("SQLi (blind, time-based)", r"probe:sqli:/restaurants"), ("reflected XSS", r"probe:reflect:/search"), ("DOM XSS (feedback preview)", r"xss:runtime\S*/feedback/preview"),
        ("SSTI (template eval)", r"probe:ssti:/admin/announcement"), ("SSTI (offer)", r"probe:ssti:/admin/offer"), ("IDOR (view order)", r"(access|auth:cross):\S*/order(?!/delete)"), ("IDOR (delete order)", r"access:\S*order/delete"),
        ("path traversal (receipt)", r"probe:traversal:/receipt/download"), ("path traversal (admin logs)", r"probe:traversal:/admin/logs"), ("debug API data exposure", r"(exposed|api:sensitive|access):\S*/api/debug"), ("admin config exposure", r"(exposed|api:sensitive|access):\S*/admin/config(?!/import)"),
        ("SSRF (logo fetch)", r"ssrf:probe:/fetch/logo"), ("SSRF (admin fetch report)", r"ssrf:probe:/admin/fetch_report"), ("XXE (import xml)", r"probe:xxe:/import/xml"), ("XXE (admin import)", r"probe:xxe:/admin/import"),
        ("open redirect", r"probe:redirect:/redirect"), ("open redirect (admin)", r"probe:redirect:/admin/redirect"), ("PyYAML deserialisation RCE", r"probe:deser:/admin/config/import"), ("phpLiteAdmin XSS", r"(product|probe:(reflect|stored)|xss):\S*phpliteadmin")])


def nua4(base):
    return AuthConfig([], "", "form", write_approved=True), _nua([("SQLi (promo code)", r"probe:sqli:/promo"), ("SQLi (product Q&A)", r"probe:sqli:/product_qa"), ("stored XSS (review name)", r"probe:stored:/submit_review\S*:(author|name)"), ("stored XSS (review comment)", r"probe:stored:/submit_review\S*:comment"),
        ("SSTI (template editor)", r"probe:ssti:/template_preview"), ("SSTI (invoice generator)", r"probe:ssti:/invoice_generator"), ("IDOR (order tracking)", r"access:.*order_tracking|probe:idor.*order_tracking"), ("IDOR (guest wishlist)", r"access:.*wishlist"),
        ("XXE (RSS parser)", r"probe:xxe:/rss_parser"), ("XXE (product import)", r"probe:xxe:/export_products"), ("path traversal (download)", r"probe:traversal:/download"), ("path traversal (media view)", r"probe:traversal:/view_media"),
        ("secrets API exposed", r"api:sensitive:/api\.php:action=secrets"), ("config API exposed", r"api:sensitive:/api\.php:action=config\b"), ("SSRF (link checker)", r"ssrf:probe:/check_link"), ("SSRF (price comparison)", r"ssrf:probe:/price_compare"),
        ("open redirect (share track)", r"probe:redirect:/redirect"), ("open redirect (social share)", r"probe:redirect:/external_link"), ("Apache CVE-2021-41773", r"CVE-2021-41773"), ("Apache CVE-2021-42013", r"CVE-2021-42013")])


def nua5(base):
    cfg = AuthConfig([Account("labuser", "labuser", "password"), Account("labadmin", "labadmin", "password")] + signup(base, "/register.php", "/login.php"), base + "/login.php", "form", write_approved=True)
    return cfg, _nua([("SQLi (second-order, autocomplete)", r"probe:sqli:/activity"), ("SQLi (blind time-based, dashboard)", r"probe:sqli:/dashboard"), ("stored XSS (SVG upload)", r"probe:stored\S*(svg|logo|upload)|upload:\S*svg|svg:"), ("reflected XSS (search)", r"probe:reflect:/projects\S*:search"),
        ("SSTI (export templates)", r"probe:ssti:/api/export_project"), ("SSTI (webhook templates)", r"probe:ssti:.*webhook"), ("Struts RCE CVE-2017-5638", r"CVE-2017-5638"), ("PHPUnit RCE CVE-2017-9841", r"CVE-2017-9841|eval-stdin"),
        ("IDOR (comment deletion)", r"access:\S*comment"), ("IDOR (project export)", r"(access|auth:cross):\S*/api/export_project"), ("XXE (project import)", r"probe:xxe:\S*import_project"), ("XXE (team import)", r"probe:xxe:\S*import_team"),
        ("path traversal (double encoding)", r"probe:traversal:/api/download_attachment"), ("path traversal (prefix bypass)", r"probe:traversal:/api/export_file"), ("SSRF (webhook URL)", r"ssrf:probe:.*webhook"), ("SSRF (feed import)", r"ssrf:probe:.*feed"),
        ("open redirect", r"probe:redirect:/redirect"), ("open redirect (logout)", r"probe:redirect:/logout"), ("backup exposed", r"exposed:/backup"), ("API keys exposed", r"(api:sensitive|exposed)\S*/admin/api\.json")])


def leaks(findings, accounts) -> list[str]:
    """Rule and field (never the value) where a credential shows. Each field is read by itself: inside JSON text, a sentence that begins with the word
    "password" would look like a stored value."""
    known = [s for a in accounts for s in (a.bearer, a.password) if s]
    return sorted({f"{f.rule_id.split(':')[0]}.{k}" for f in findings for k, v in f.__dict__.items()
                   for text in (v if isinstance(v, list) else [v]) if isinstance(text, str) and any(shows_secret(text, s) for s in known)})


def main(kind, base):
    if kind == "lab":
        return lab_negative()
    cfg, expect = {"juice": juice, "crapi": crapi, "dvwa": dvwa, "nodegoat": nodegoat, "webgoat": webgoat, "dvga": dvga, "vampi": vampi, "wrongsecrets": wrongsecrets, "nua1": nua1, "nua2": nua2, "nua3": nua3, "nua4": nua4, "nua5": nua5}[kind](base)
    if cfg.write_approved:                                        # every target here is a throw-away container, so the tests that save and upload may run
        cfg.manifest = {**(cfg.manifest or {}), "disposable": True}
    from bench import provenance, scoring
    repo = os.environ.get("BENCH_SOURCE_CODE", "")               # the target's own source folder: a second, separate score ("with source code"); never mixed with the score without it
    if repo:
        kind += "-src"
    stamp = provenance.Stamp(kind, expect)
    t0 = time.time()
    wa = asyncio.run(WebAuditor(guard(), base, "advanced", crawl={"enabled": True, "max_pages": 40, "max_depth": 3, "max_seconds": 150, "js": True, **({"repo": repo} if repo else {})}, auth_cfg=cfg).run())
    if any(f.rule_id == "coverage:unreachable" for f in wa.findings):
        print(f"NOT TESTED: {base} did not answer. No score is written: a target that is down is not a target with misses.")
        return 1
    print(f"\n===== AEGIS vs {kind} ({base}) - {time.time() - t0:.0f}s, {len(wa.findings)} findings =====")
    print("\nCHECKS RUN:")
    for c in wa.checks:
        print(f"  {c.status:9} {c.id:18} {str(c.detail)[:230 if c.id != 'authenticated' else 1500]}")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for a in wa.assets:
        if a["type"] == "auth_session":
            print(f"  LOGIN [{a['value']}] ok={a['ok']}: {str(a['detail'])[:400]}")
    if os.environ.get("BENCH_DEBUG", "1") == "1":
        from aegis.modules import probes as _p
        for lab_, (_s, r_) in wa._auth.items():
            print(f"  DEBUG [{lab_}] probe targets: " + ", ".join(f"{u.split('//',1)[-1][:70]}|{k}" for u, k in _p.targets(r_)))
            print(f"  DEBUG [{lab_}] GET forms: " + ", ".join(f"{f['action_url'][-40:]}({','.join(x['name'] for x in f['inputs'] if x['name'])})" for f in r_.forms if f['method'] == 'get')[:900])
    if os.environ.get("BENCH_DEBUG", "1") == "1":
        for lab_, rr_ in [("anonymous", wa.crawl_res)] + [(k, v[1]) for k, v in wa._auth.items()]:
            if rr_ is None:
                continue
            print(f"  DEBUG [{lab_}] pages crawled ({len(rr_.pages)}): " + ", ".join(sorted(u.split('//', 1)[-1].split('/', 1)[-1][:40] for u in rr_.pages))[:1500])
            print(f"  DEBUG [{lab_}] forms ({len(rr_.forms)}): " + "; ".join(f"{f['method']} {f['action_url'].split('//', 1)[-1].split('/', 1)[-1][:35]}({','.join(x['name'] + ':' + x['type'][:4] for x in f['inputs'] if x['name'])[:70]})" for f in rr_.forms)[:2200])
    print("\nFINDINGS (severity / verification / rule / title):")
    for f in sorted(wa.findings, key=lambda f: (order.get(f.severity, 5), f.rule_id)):
        print(f"  {f.severity:8} {str(f.verification):13} {f.rule_id[:60]:60} {f.title[:110]}")
    print("\nKNOWN WEAKNESSES OF THIS TARGET vs WHAT AEGIS REPORTED:")
    states = {name: scoring.status(rx, wa.findings) for name, rx in expect}
    for name, st in states.items():
        print(f"  {({'found': 'FOUND ', 'manual_required': 'MANUAL', 'missed': 'missed'})[st]}  {name}")
    cnt = scoring.counts(states)
    print(f"\n  SCORE: {cnt['found']}/{cnt['total']} of the listed known weaknesses were found; {cnt['manual']} more were pointed at but need a person to confirm (this list is NOT all of the target's flaws)")
    res = [(n, st == scoring.FOUND) for n, st in states.items()]
    scoring.show(scoring.score(res), kind)
    for line in scoring.regress(kind, dict(res), manual=[n for n, st in states.items() if st == scoring.MANUAL]):
        print("  " + line)
    covered = [f for f in wa.findings if f.severity in ("critical", "high") and not any(re.search(rx, f.rule_id + " " + f.title + " " + f.url, re.I) for _, rx in expect)]
    print(f"  unclassified high/critical findings (need a human look, NOT called false positives): {len(covered)}")
    for f in covered[:12]:
        print(f"      {f.severity:8} {f.rule_id[:70]}")
    by_engine = {}
    for f in wa.findings:
        by_engine[f.source] = by_engine.get(f.source, 0) + 1
    signed = sum(1 for s in wa.assets if s["type"] == "auth_session" and s["ok"])
    skipped = {c.id: c.detail for c in wa.checks if c.status != "executed"}
    provenance.save(kind, {"target": kind, "provenance": stamp.finish(), "counts": cnt, "states": states, "found": dict(res), "metrics": scoring.score(res), "findings_by_engine": by_engine,
                           "signed_in_accounts": signed, "checks_not_run": skipped, "requests_note": wa.details.get("stateful", "")})
    print("RESULT-JSON " + json.dumps({"target": kind, "provenance": stamp.d, "states": states, "found": dict(res)}))
    from aegis.remediation import guide_for
    print("\nHOW TO FIX (first steps, per reported item):")
    shown = set()
    for name, rx in expect:
        for f in wa.findings:
            if re.search(rx, f.rule_id + " " + f.title + " " + f.url + " " + (f.evidence or ""), re.I):
                g = guide_for(f.__dict__)
                if g["what"] not in shown:
                    shown.add(g["what"])
                    print(f"  * {name}: {g['steps'][0][:170]}" + (f" | {g['steps'][1][:110]}" if len(g['steps']) > 1 else ""))
                break
    for a in wa.assets:
        if a["type"] == "access_matrix":
            print("\nACCESS MATRIX:", json.dumps(a["matrix"]))
    leaked = leaks(wa.findings, cfg.accounts)
    print("\nSECRET LEAK CHECK:", "LEAK FOUND in " + ", ".join(leaked) if leaked else "no credential or token appears in the findings")
    return 1 if leaked else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "").rstrip("/")))
