"""Authenticated assessment using test accounts supplied by the client.

What this does, and the limits that keep it safe on a live system:

* Credentials live in memory for the duration of the scan only. They are never written to the
  database, report, audit log or scan parameters, and every finding is scrubbed before saving.
* ONE login attempt per account. A failed login stops that account (no retries, no guessing) so the
  client's account cannot be locked out by AEGIS.
* The logged-in crawl is GET-only and skips logout/delete/pay style links - AEGIS looks at what a user
  can reach; it does not press the buttons. Forms are recorded, not submitted.
* Access-control tests compare what each account can fetch against what it was linked to.
* Logout is exercised at the very end, for the test account's own session only.

Nothing here proves business-logic safety; see the coverage matrix for what is still manual.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse, parse_qsl

import httpx

from ..models import Finding, Verification as V
from ..scope import ScopeError
from . import crawler

CONF, LIKELY, MANUAL = V.CONFIRMED.value, V.LIKELY.value, V.NEEDS_MANUAL.value
UA = "AEGIS-Assessment/0.1 (authorised security assessment)"
LOGIN_PATHS = ["/login", "/signin", "/sign-in", "/account/login", "/user/login", "/users/sign_in", "/wp-login.php", "/auth/login", "/admin/login", "/administrator/index.php"]
DENIED = re.compile(r"(?i)(access denied|forbidden|not authori[sz]ed|permission denied|no permission|unauthori[sz]ed|you do not have (access|permission)|insufficient privileges|please (log|sign) ?in|session (has )?expired)")
FAILED = re.compile(r"(?i)(invalid (user|credentials|login|password|username)|incorrect (user|password|credentials)|wrong (user|password)|login failed|authentication failed|bad credentials|try again|do(es)? not match|account (is )?(locked|disabled))")
LOGOUT = re.compile(r"(?i)(log ?out|sign ?out|signoff|logoff)")


@dataclass
class Account:
    label: str                       # e.g. "user", "admin", "user-B": used only to describe results
    username: str = ""
    password: str = field(default="", repr=False)
    cookie: str = field(default="", repr=False)     # alternative: a session cookie string copied from the client's test login (SSO/MFA sites)
    bearer: str = field(default="", repr=False)     # alternative: an API bearer token

    def secrets(self) -> list[str]:
        return [x for x in (self.password, self.cookie, self.bearer) if x and len(x) >= 4]

    def __repr__(self):
        return f"Account(label={self.label!r}, username={self.username!r}, credentials=<hidden>)"


@dataclass
class AuthConfig:
    accounts: list[Account]
    login_url: str = ""
    login_mode: str = "form"         # "form" (HTML login form) or "json" (POST JSON to login_url)
    json_user_key: str = "username"
    json_pass_key: str = "password"

    def secrets(self) -> list[str]:
        return [s for a in self.accounts for s in a.secrets()]

    def public(self) -> dict:
        """What may be stored with the scan: labels and mode only - never credentials, never usernames."""
        return {"accounts": [a.label for a in self.accounts], "mode": self.login_mode}


def scrub(text: str, secrets: list[str]) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, "[REDACTED]")
    return text


@dataclass
class Session:
    account: Account
    client: httpx.AsyncClient | None = None
    ok: bool = False
    detail: str = ""
    landing: str = ""
    login_page: str = ""
    pre_cookies: dict = field(default_factory=dict)
    login_set_cookies: list = field(default_factory=list)
    logout: list = field(default_factory=list)      # (kind, url, form) candidates
    token: str = field(default="", repr=False)      # token issued by a JSON login; scrubbed from all output


def _new_client(extra_headers=None) -> httpx.AsyncClient:
    h = {"User-Agent": UA}
    h.update(extra_headers or {})
    return httpx.AsyncClient(headers=h, timeout=20, verify=False)   # nosec B501 - same reason as the main auditor: cert validity is reported separately


def _cookie_dict(client: httpx.AsyncClient) -> dict:
    return {c.name: c.value for c in client.cookies.jar}


def _pick_login_form(forms: list[dict]):
    for f in forms:
        pw = [x for x in f["inputs"] if x["type"] == "password"]
        if len(pw) == 1:       # two password boxes = registration / change-password form: never touch
            return f
    return None


def _fill(form: dict, user: str, pw: str) -> dict:
    data, user_set = {}, False
    pw_field = next(x["name"] for x in form["inputs"] if x["type"] == "password")
    cands = [x for x in form["inputs"] if x["type"] in ("text", "email", "tel", "input") and x["name"] != pw_field]
    best = next((x for x in cands if re.search(r"(?i)user|email|login|uname|account|name", x["name"])), cands[0] if cands else None)
    for x in form["inputs"]:
        if x["type"] in ("submit", "button", "image", "reset"):
            if x["name"] and x.get("value"):
                data.setdefault(x["name"], x["value"])
            continue
        if x["type"] in ("checkbox", "radio"):
            continue
        data[x["name"]] = x["value"]
    if best:
        data[best["name"]] = user
        user_set = True
    data[pw_field] = pw
    return data if user_set else {}


async def _hop(aud, client, method, url, **kw):
    """One scope-checked request, then follow redirects with GET (as a browser does after a POST)."""
    r = None
    for hop in range(6):
        aud.g.check_url(url, "auth")
        await aud.g.throttle()
        r = await client.request(method if hop == 0 else "GET", url, follow_redirects=False, **(kw if hop == 0 else {}))
        yield r
        if r.is_redirect and r.headers.get("location"):
            url = urljoin(url, r.headers["location"])
            continue
        return


async def login(aud, cfg: AuthConfig, acct: Account, known_forms: list[dict]) -> Session:
    s = Session(account=acct)
    secrets = cfg.secrets()
    # ---- credential styles that need no form ----
    if acct.cookie or acct.bearer:
        hdr = {}
        if acct.bearer:
            hdr["Authorization"] = "Bearer " + acct.bearer
        if acct.cookie:
            hdr["Cookie"] = acct.cookie
        s.client = _new_client(hdr)
        r = await aud.get(aud.base + "/", client=s.client)
        s.ok = bool(r is not None and r.status_code < 400)
        s.landing = aud.base + "/"
        s.detail = ("session token supplied by the operator; AEGIS did not perform a login. " + ("Home page reachable with it." if s.ok else "Home page was not reachable with it."))
        if r is not None:
            _note_logout(s, r, aud.base + "/")
        return s
    s.client = _new_client()
    try:
        if cfg.login_mode == "json":
            return await _login_json(aud, cfg, acct, s)
        page = None
        urls = [cfg.login_url] if cfg.login_url else []
        form = None
        # reuse forms the anonymous crawl already saw
        for f in known_forms:
            if cfg.login_url and f["page"].rstrip("/") != cfg.login_url.rstrip("/"):
                continue
            if _pick_login_form([f]):
                form, page = f, f["page"]
                break
        if not form:
            for u in urls + [aud.base + p for p in LOGIN_PATHS]:
                r = await aud.get(u, client=s.client)
                if r is None or r.status_code >= 400 or "html" not in r.headers.get("content-type", ""):
                    continue
                p = crawler.parse_html(r.text[:600_000])
                for f in p.forms:
                    f["page"], f["action_url"] = u, crawler.normalise(urljoin(u, f["action"] or u))
                form = _pick_login_form(p.forms)
                if form:
                    page = u
                    break
        if not form:
            s.detail = "no login form found (tried: " + (cfg.login_url or "common login paths") + "). Give the login page address or use a session cookie."
            return s
        s.login_page = page
        # fresh page load = the pre-login cookies we compare against for session fixation
        await aud.get(page, client=s.client)
        s.pre_cookies = _cookie_dict(s.client)
        data = _fill(form, acct.username, acct.password)
        if not data:
            s.detail = "login form found but no username field could be identified"
            return s
        action = form.get("action_url") or page
        kw = {"data": data, "headers": {"Referer": page, "Origin": f"{urlparse(page).scheme}://{urlparse(page).netloc}"}}
        if form["method"] == "get":
            s.detail = "refused: the login form uses GET, so the password would be placed in the URL"
            return s
        last = None
        async for r in _hop(aud, s.client, "POST", action, **kw):
            last = r
            s.login_set_cookies += r.headers.get_list("set-cookie")
        land = last                      # _hop already followed the redirect chain, so this is the page the user lands on
        home = await aud.get(aud.base + "/", client=s.client)
        s.landing = str(land.url) if land is not None else aud.base + "/"
        s.ok, s.detail = _judge(s, last, land, home, page)
        for resp, u in ((land, s.landing), (home, aud.base + "/")):
            if resp is not None:
                _note_logout(s, resp, u)
        return s
    except ScopeError as e:
        s.detail = f"login refused by scope: {e}"
        return s
    except httpx.HTTPError as e:
        s.detail = f"login request failed: {type(e).__name__}"
        return s
    finally:
        s.detail = scrub(s.detail, secrets)


async def _login_json(aud, cfg, acct, s: Session) -> Session:
    url = cfg.login_url or aud.base + "/api/login"
    aud.g.check_url(url, "auth")
    await aud.g.throttle()
    s.login_page = url
    s.pre_cookies = {}
    r = await s.client.post(url, json={cfg.json_user_key: acct.username, cfg.json_pass_key: acct.password}, headers={"Origin": f"{urlparse(url).scheme}://{urlparse(url).netloc}"})
    s.login_set_cookies = r.headers.get_list("set-cookie")
    token = None
    try:
        j = r.json()
        for k in ("token", "access_token", "accessToken", "jwt", "id_token", "authToken"):
            v = j.get(k) or (j.get("data") or {}).get(k) if isinstance(j, dict) else None
            if isinstance(v, str) and len(v) > 10:
                token = v
                break
    except ValueError:
        pass
    if token:
        s.client.headers["Authorization"] = "Bearer " + token
        s.token = token
    s.ok = r.status_code < 400 and bool(token or s.login_set_cookies)
    s.landing = aud.base + "/"
    s.detail = f"JSON login returned HTTP {r.status_code}; " + ("token received" if token else "session cookie set" if s.login_set_cookies else "no token or session cookie issued")
    return s


def _judge(s: Session, post_resp, land, home, login_page) -> tuple[bool, str]:
    """Decide whether the login worked. Conservative: when unsure, say 'not confirmed' and do NOT run authenticated checks."""
    texts = [t.text[:200_000] for t in (post_resp, land, home) if t is not None and "html" in t.headers.get("content-type", "")]
    blob = " ".join(texts)
    if FAILED.search(post_resp.text[:50_000] if post_resp is not None else ""):
        return False, "the site answered with a login-failure message (wrong username/password, or the account is locked). AEGIS made one attempt only and stopped."
    still_login = land is not None and "html" in land.headers.get("content-type", "") and bool(_pick_login_form(crawler.parse_html(land.text[:300_000]).forms)) \
        and crawler.normalise(str(land.url)).rstrip("/") == crawler.normalise(login_page).rstrip("/")
    if still_login:
        return False, "after submitting, the login form is shown again - login not accepted"
    cookies_changed = bool(s.login_set_cookies) or _cookie_dict(s.client) != s.pre_cookies
    logout_seen = bool(LOGOUT.search(blob))
    if cookies_changed and logout_seen:
        return True, "login accepted (session cookie issued and a log-out control is now visible)"
    if cookies_changed and not _pick_login_form(crawler.parse_html(home.text[:300_000]).forms if home is not None else []):
        return True, "login probably accepted (new session cookie, no login form shown) - no log-out control seen to confirm"
    return False, "could not confirm the login worked (no new session cookie or no signed-in page). Authenticated checks were NOT run for this account."


def _note_logout(s: Session, resp, url):
    if "html" not in resp.headers.get("content-type", ""):
        return
    p = crawler.parse_html(resp.text[:300_000])
    for a in re.finditer(r"""<a\b[^>]*href=["']([^"']+)["'][^>]*>(.*?)</a>""", resp.text[:300_000], re.I | re.S):
        if LOGOUT.search(a.group(1)) or LOGOUT.search(re.sub(r"<[^>]+>", " ", a.group(2))):
            s.logout.append(("link", urljoin(url, a.group(1)), None))
    for f in p.forms:
        if LOGOUT.search(f["action"] or "") and f["method"] == "post":
            s.logout.append(("form", urljoin(url, f["action"]), f))


# --------------------------------------------------------------- session & access-control checks ---
def _is_login_like(text: str) -> bool:
    return bool(_pick_login_form(crawler.parse_html(text[:300_000]).forms)) or bool(DENIED.search(text[:20_000]))


def _similar(a: str, b: str) -> bool:
    if not a or not b:
        return False
    la, lb = len(a), len(b)
    return min(la, lb) / max(la, lb) >= 0.9 and hashlib.sha1(a[:2000].encode(errors="ignore"), usedforsecurity=False).hexdigest() == hashlib.sha1(b[:2000].encode(errors="ignore"), usedforsecurity=False).hexdigest()


def cookie_findings(aud, s: Session) -> list[Finding]:
    out, https = [], aud.base.startswith("https")
    for sc in s.login_set_cookies:
        name = sc.split("=", 1)[0].strip()
        low = sc.lower()
        if not re.search(r"(?i)sess|auth|token|sid|jwt|login|remember", name):
            continue
        issues = [i for i, bad in (("Secure", https and "secure" not in low), ("HttpOnly", "httponly" not in low), ("SameSite", "samesite" not in low)) if bad]
        if issues:
            out.append(Finding(title=f"Session cookie '{name}' set at login is missing {'/'.join(issues)}", category="session-management",
                               severity="high" if ("Secure" in issues or "HttpOnly" in issues) else "medium", asset=aud.host, source="aegis-auth", url=s.login_page,
                               evidence=f"Set-Cookie after login: {name}=… flags: {low.split(';', 1)[1].strip() if ';' in low else '(none)'}", confidence="high", verification=CONF,
                               cwe=["CWE-614" if "Secure" in issues else "CWE-1004"], rule_id=f"auth:cookie:{name}:{'-'.join(issues)}",
                               impact="The cookie that proves a user is logged in can be stolen by script (HttpOnly), sent over plain HTTP (Secure) or abused cross-site (SameSite).",
                               remediation="Set Secure; HttpOnly; SameSite=Lax (or Strict) on the session cookie."))
    for name, before in s.pre_cookies.items():
        if re.search(r"(?i)sess|sid|auth|token", name) and _cookie_dict(s.client).get(name) == before and before:
            out.append(Finding(title=f"Session identifier '{name}' is not renewed at login (session fixation)", category="session-management", severity="high",
                               asset=aud.host, source="aegis-auth", url=s.login_page, confidence="high", verification=CONF, cwe=["CWE-384"], rule_id=f"auth:fixation:{name}",
                               evidence=f"Cookie {name} had the same value before and after a successful login.",
                               impact="An attacker who plants a known session id in a victim's browser can take over the account once the victim logs in.",
                               remediation="Issue a new session id on every login (e.g. regenerate/rotate the session) and invalidate the old one."))
    return out


async def anonymous_exposure(aud, anon_res, auth_res: crawler.CrawlResult, label: str, cap=60) -> list[Finding]:
    """Pages only the logged-in crawl found: can an anonymous visitor fetch them too?"""
    out = []
    cands = [u for u, i in auth_res.pages.items() if i["status"] == 200 and u not in anon_res.pages and "html" in i.get("ctype", "")][:cap]
    for u in cands:
        anon = _new_client()          # a fresh cookie-less visitor for every page, so one request cannot log the next one in
        try:
            r = await aud.get(u, client=anon)
            if r is None or r.status_code != 200 or r.is_redirect:
                continue
            txt, ref = r.text[:300_000], auth_res.texts.get(u, "")
            if _is_login_like(txt) or not _similar(txt, ref):
                continue
            out.append(Finding(title="Page meant for logged-in users is reachable without logging in", category="access-control", severity="high", asset=aud.host,
                               source="aegis-auth", url=u, rule_id=f"auth:anon-access:{urlparse(u).path}", confidence="medium", verification=LIKELY, cwe=["CWE-306", "CWE-862"],
                               evidence=f"As '{label}' this page was found by following links after login. A visitor with no cookies received HTTP 200 with the same content.",
                               impact="Anyone on the internet can read content or use functions that are supposed to need an account.",
                               remediation="Enforce authentication on the server for every protected route (not only by hiding the link), e.g. a login-required middleware/filter, and return 302 to login or 401/403."))
        finally:
            await anon.aclose()
    return out


async def cross_account(aud, sessions: dict, results: dict, cap=50) -> list[Finding]:
    """For each ordered pair (A, B): fetch pages A reached that B was never linked to, using B's session."""
    out = []
    labels = list(sessions)
    for a in labels:
        for b in labels:
            if a == b:
                continue
            ra, rb = results[a], results[b]
            cands = [u for u, i in ra.pages.items() if i["status"] == 200 and "html" in i.get("ctype", "") and u not in rb.pages][:cap]
            hits = 0
            for u in cands:
                r = await aud.get(u, client=sessions[b].client)
                if r is None or r.status_code != 200 or r.is_redirect:
                    continue
                txt = r.text[:300_000]
                if _is_login_like(txt):
                    continue
                path = urlparse(u).path
                idor = bool(re.search(r"(?i)[?&](id|uid|user|user_id|account|order|invoice|doc|file|profile)=\d+", u) or re.search(r"/\d{1,12}(/|$)", path))
                adminish = bool(re.search(r"(?i)/(admin|manage|manager|staff|moderator|settings|users?|roles?|billing|reports?)(/|$)", path))
                same = _similar(txt, ra.texts.get(u, ""))
                sev = "high" if (adminish or idor) else "medium"
                kind = "object-level (possible IDOR)" if idor else "function-level (possible privilege escalation)" if adminish else "access"
                hits += 1
                out.append(Finding(title=f"Account '{b}' can open a page that only '{a}' was shown ({kind})", category="access-control", severity=sev, asset=aud.host,
                                   source="aegis-auth", url=u, rule_id=f"auth:cross:{a}>{b}:{path}:{urlparse(u).query}", confidence="medium", verification=LIKELY,
                                   cwe=["CWE-639" if idor else "CWE-285", "CWE-862"],
                                   evidence=f"'{a}' reached this page through its own links; '{b}' never saw a link to it, but fetching it directly returned HTTP 200 "
                                            f"({'identical' if same else 'different'} content, not a login/denied page).",
                                   impact="A user can read or act on data/functions belonging to another user or role by changing the URL.",
                                   remediation="Check authorisation on the server for every request: confirm the signed-in user owns the object (user id check) or has the role the function needs; never rely on hidden links.",
                                   description="Needs a human check: the page may be intentionally shared. Open it as both accounts and compare."))
                if hits >= 15:
                    break
    return out


async def logout_check(aud, s: Session, protected_url: str) -> list[Finding]:
    """Log the test account out, then try the OLD session on a protected page."""
    if not s.logout:
        return []
    kind, url, form = s.logout[0]
    if not s.client or not s.ok:
        return []
    old_cookies = _cookie_dict(s.client)
    old_headers = {k: v for k, v in s.client.headers.items() if k.lower() == "authorization"}
    try:
        if kind == "link":
            await aud.get(url, client=s.client)
        else:
            data = {x["name"]: x["value"] for x in form["inputs"] if x["type"] == "hidden"}
            async for _ in _hop(aud, s.client, "POST", url, data=data):
                pass
    except (ScopeError, httpx.HTTPError):
        return []
    replay = _new_client(old_headers)
    for k, v in old_cookies.items():
        replay.cookies.set(k, v, domain=urlparse(aud.base).hostname)
    try:
        r = await aud.get(protected_url, client=replay)
    finally:
        await replay.aclose()
    if r is not None and r.status_code == 200 and not r.is_redirect and not _is_login_like(r.text[:300_000]):
        return [Finding(title="Session stays valid after logout", category="session-management", severity="medium", asset=aud.host, source="aegis-auth", url=protected_url,
                        rule_id="auth:logout-no-invalidate", confidence="medium", verification=LIKELY, cwe=["CWE-613"],
                        evidence=f"After the test account logged out, replaying its previous session cookie still returned HTTP 200 with signed-in content ({protected_url}).",
                        impact="A stolen or shared session keeps working after the user logs out.",
                        remediation="Destroy the session on the server at logout (not just delete the browser cookie) and reject the old id.")]
    return []


def cache_findings(aud, res: crawler.CrawlResult) -> list[Finding]:
    bad = [u for u, i in res.pages.items() if i["status"] == 200 and "html" in i.get("ctype", "") and "no-store" not in i.get("cache", "").lower() and "private" not in i.get("cache", "").lower()]
    if len(bad) >= 1:
        return [Finding(title="Signed-in pages can be stored in browser/proxy caches", category="session-management", severity="low", asset=aud.host, source="aegis-auth", url=bad[0],
                        rule_id="auth:cache-control", confidence="high", verification=CONF, cwe=["CWE-525"], evidence=f"{len(bad)} signed-in page(s) sent without Cache-Control: no-store/private, e.g. {bad[0]}",
                        impact="On a shared computer the next person can use the Back button to see a previous user's data.",
                        remediation="Send 'Cache-Control: no-store' on every authenticated response.")]
    return []
