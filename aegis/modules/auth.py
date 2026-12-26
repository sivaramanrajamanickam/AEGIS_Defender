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

import asyncio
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
    login_mode: str = "form"         # "form" (HTML login form; falls back to the browser when the page has none), "json" (POST JSON to login_url), "oauth" (client id and secret as username and password, sent to the token address in login_url) or "browser" (real headless browser fills the form)
    json_user_key: str = "username"
    json_pass_key: str = "password"
    user_selector: str = ""          # browser login: CSS selector of the username box, e.g. "#credential" (optional; auto-detected when empty)
    pass_selector: str = ""          # browser login: CSS selector of the password box, e.g. "#password"
    submit_selector: str = ""        # browser login: CSS selector of the login button (optional)
    manual_wait: int = 600           # manual login: seconds to wait for the person to log in
    allow_invalid_tls: bool = False  # default: refuse to send credentials/tokens to a site whose certificate does not verify
    verify_url: str = ""             # optional identity check after login, e.g. /api/me (path or full URL) - must answer 200 while signed in
    verify_text: str = ""            # optional text that the verify_url answer must contain, e.g. the account's username
    manifest: dict | None = None     # controlled-testing manifest (identities, seeded resources, ownership): see modules/interaction_engine.py
    write_approved: bool = False     # operator approval for state-changing test requests (needs profile advanced + a manifest that says disposable: true)

    token_secret: str = field(default="", repr=False)                            # optional: the signing secret of the TEST system's tokens, for tests with validly signed but changed tokens
    foreign_tokens: list[str] = field(default_factory=list, repr=False)           # optional: tokens the same login provider issued for ANOTHER service; this site must refuse them

    def secrets(self) -> list[str]:
        return [s for a in self.accounts for s in a.secrets()] + [s for s in (self.token_secret, *self.foreign_tokens) if len(s) >= 4]

    def public(self) -> dict:
        """What may be stored with the scan: labels and mode only - never credentials, never usernames."""
        return {"accounts": [a.label for a in self.accounts], "mode": self.login_mode}


# Test accounts often have a password that is an ordinary word. Blacking that word out everywhere would spoil AEGIS's own sentences ("New users
# may choose [REDACTED]s") without hiding anything, so such a word is only hidden where it stands as a value (password=password, "pw": "admin").
PLAIN_WORDS = {"password", "admin", "administrator", "secret", "test", "user", "guest", "login", "root", "token", "demo", "default"}


def _secret_rx(secret: str) -> re.Pattern:
    word = re.escape(secret)
    return re.compile(rf"""([=:]\s*\\?["']?){word}(?![\w-])""" if secret in PLAIN_WORDS else f"(){word}")


def scrub(text: str, secrets: list[str]) -> str:
    for s in secrets:
        if s:
            text = _secret_rx(s).sub(r"\1[REDACTED]", text)
    return text


def shows_secret(text: str, secret: str) -> bool:
    """Would scrub() still find something to hide? Used as a last check on finished reports."""
    return bool(secret) and bool(_secret_rx(secret).search(text))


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
    page_set_cookies: list = field(default_factory=list)      # Set-Cookie headers of the login page itself (the session cookie is often issued there, before the password is sent)
    logout: list = field(default_factory=list)      # (kind, url, form) candidates
    token: str = field(default="", repr=False)      # token issued by a JSON login; scrubbed from all output
    storage: dict = field(default_factory=dict, repr=False)      # browser login: localStorage/sessionStorage of the signed-in page (for the JavaScript crawl)
    extra_secrets: list = field(default_factory=list, repr=False)   # browser login: session cookie/token values, scrubbed from all output


def _new_client(extra_headers=None, verify: bool = True) -> httpx.AsyncClient:
    """Signed-in clients VERIFY the site's certificate by default: credentials and session tokens must not go to an impostor.
    (Certificate problems are reported by the TLS checks; `allow_invalid_tls` lets a test copy with a self-signed certificate be tested.)"""
    h = {"User-Agent": UA}
    h.update(extra_headers or {})
    from . import careful
    return httpx.AsyncClient(headers=h, timeout=20, verify=verify, event_hooks=careful.hooks())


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


async def _tls_problem(aud, cfg) -> str:
    """Before any credential or token is sent: does the site's certificate verify? Returns a message if not."""
    if cfg.allow_invalid_tls or not aud.base.startswith("https://"):
        return ""
    try:
        aud.g.check_url(aud.base + "/", "auth")
        await aud.g.throttle()
        async with _new_client() as c:
            await c.get(aud.base + "/")
    except ScopeError:
        raise
    except httpx.HTTPError as e:
        if "CERTIFICATE" in str(e).upper() or "SSL" in str(e).upper():
            return ("the site's security certificate does not verify (" + str(e)[:90] + "). Login was NOT attempted, so no password or session token was sent to a possibly fake server. "
                    "Fix the certificate, or tick 'allow invalid certificate' only for a test copy you trust.")
    return ""


async def login(aud, cfg: AuthConfig, acct: Account, known_forms: list[dict]) -> Session:
    """Log one account in (form / json / browser / manual / supplied cookie), then apply the optional identity check."""
    if cfg.login_mode != "manual":                                   # manual: the person sees the browser's own certificate warning
        try:
            bad = await _tls_problem(aud, cfg)
        except ScopeError as e:
            return Session(account=acct, detail=f"login refused by scope: {e}")
        if bad:
            return Session(account=acct, detail=bad)
    s = await _login_inner(aud, cfg, acct, known_forms)
    if cfg.login_mode == "manual":
        s.detail += (" [STATUS: UNTESTED LIVE - the visible-window login has been exercised only with a simulated person in automated tests, not on a real staging site. "
                     "Until you have tried it once with a throw-away test account (check the cookie/storage capture and that nothing secret appears in the report), treat everything found through it as needing manual confirmation.]")
    if s.ok and cfg.verify_url:
        u = cfg.verify_url if cfg.verify_url.startswith("http") else aud.base + "/" + cfg.verify_url.lstrip("/")
        secrets = cfg.secrets() + s.extra_secrets + ([s.token] if s.token else [])
        try:
            aud.g.check_url(u, "auth")
            r = await aud.get(u, client=s.client)
        except ScopeError as e:
            r = None
            s.detail += f" Identity check refused by scope: {e}."
        good = r is not None and r.status_code == 200 and (not cfg.verify_text or cfg.verify_text in r.text)
        if good:
            s.detail += f" Identity check passed ({u} answered 200" + (f" and contains the expected text)" if cfg.verify_text else ")") + "."
        else:
            s.ok = False
            s.detail += f" BUT the identity check failed ({u} answered " + (str(r.status_code) if r is not None else "nothing") + (" without the expected text" if r is not None and r.status_code == 200 else "") + "), so this is NOT treated as a signed-in session."
        s.detail = scrub(s.detail, secrets)
    return s


async def _login_inner(aud, cfg: AuthConfig, acct: Account, known_forms: list[dict]) -> Session:
    s = Session(account=acct)
    secrets = cfg.secrets()
    # ---- credential styles that need no form ----
    if acct.cookie or acct.bearer:
        hdr = {}
        if acct.bearer:
            hdr["Authorization"] = "Bearer " + acct.bearer
        if acct.cookie:
            hdr["Cookie"] = acct.cookie
        s.client = _new_client(hdr, verify=not cfg.allow_invalid_tls)
        r = await aud.get(aud.base + "/", client=s.client)
        s.ok = bool(r is not None and r.status_code < 400)
        s.landing = aud.base + "/"
        known = [cfg.verify_url] if cfg.verify_url else []
        known += [str(x.get("path", "")) for x in (getattr(aud, "crawl_opts", None) or {}).get("seeds") or [] if str(x.get("method", "GET")).upper() == "GET"]
        for u in known[:12] if r is not None and not s.ok else []:            # an API often has no home page: try the addresses the operator named
            u = re.sub(r"<[^>]+>|\{[^}]+\}", "1", u)
            r2 = await aud.get(u if u.startswith("http") else aud.base + "/" + u.lstrip("/"), client=s.client)
            if r2 is not None and r2.status_code < 400:
                s.ok = True
                s.detail = f"session token supplied by the operator; AEGIS did not perform a login. There is no home page, but {u} answered with it."
                return s
        if not s.ok and cfg.write_approved and (cfg.manifest or {}).get("disposable") is True:        # an API that only accepts orders: send one to the throw-away copy, with and without the token
            for x in [x for x in (getattr(aud, "crawl_opts", None) or {}).get("seeds") or [] if str(x.get("method", "")).upper() == "POST"][:4]:
                u = re.sub(r"<[^>]+>|\{[^}]+\}", "1", str(x.get("path", "")))
                u, body = u if u.startswith("http") else aud.base + "/" + u.lstrip("/"), {str(k): "1" for k in x.get("body") or x.get("params") or []}
                async with _new_client(verify=not cfg.allow_invalid_tls) as bare:
                    without = await aud.get(u, client=bare, method="POST", json=body)
                mine = await aud.get(u, client=s.client, method="POST", json=body)
                if without is not None and without.status_code in (401, 403) and mine is not None and mine.status_code < 400:
                    s.ok = True
                    s.detail = f"session token supplied by the operator; AEGIS did not perform a login. There is no page to open, but {urlparse(u).path} accepts a request with the token and refuses one without it."
                    return s
        s.detail = ("session token supplied by the operator; AEGIS did not perform a login. " + ("Home page reachable with it." if s.ok else "Home page was not reachable with it."))
        if r is not None:
            _note_logout(s, r, aud.base + "/")
        return s
    s.client = _new_client(verify=not cfg.allow_invalid_tls)
    try:
        if cfg.login_mode in ("json", "oauth"):
            return await _login_json(aud, cfg, acct, s)
        if cfg.login_mode == "browser":
            return await _login_browser(aud, cfg, acct, s)
        if cfg.login_mode == "manual":
            return await _login_manual(aud, cfg, acct, s)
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
            from . import jscrawl
            if jscrawl.available()[0]:           # the form is probably drawn by JavaScript (React/Next.js/Vue...): use a real browser
                return await _login_browser(aud, cfg, acct, s, note="no HTML login form in the page source, so a headless browser was used. ")
            s.detail = "no login form found (tried: " + (cfg.login_url or "common login paths") + "). The page may draw its form with JavaScript: install the browser add-on (pip install playwright) or use a session cookie."
            return s
        s.login_page = page
        # fresh page load = the pre-login cookies we compare against for session fixation
        fresh = await aud.get(page, client=s.client)
        s.pre_cookies = _cookie_dict(s.client)
        if fresh is not None:
            s.page_set_cookies = fresh.headers.get_list("set-cookie")
        if fresh is not None and fresh.status_code < 400 and "html" in fresh.headers.get("content-type", ""):
            # hidden fields (CSRF / anti-forgery tokens) belong to THIS session: take them from the page just loaded, not from the earlier crawl
            try:
                pf = crawler.parse_html(fresh.text[:600_000])
                for f2 in pf.forms:
                    f2["page"], f2["action_url"] = page, crawler.normalise(urljoin(page, f2["action"] or page))
                new = _pick_login_form(pf.forms)
                if new:
                    form = new
            except Exception:
                pass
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
    if cfg.login_mode == "oauth":
        r = await s.client.post(url, data={"grant_type": "client_credentials"}, auth=(acct.username, acct.password))
    else:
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
    s.detail = f"{'OAuth' if cfg.login_mode == 'oauth' else 'JSON'} login returned HTTP {r.status_code}; " + ("token received" if token else "session cookie set" if s.login_set_cookies else "no token or session cookie issued")
    return s


# ------------------------------------------------------------------ browser (JavaScript sites) login ---
FIND_FIELDS_JS = """(sel) => {
  const vis = e => { const r = e.getBoundingClientRect(), st = getComputedStyle(e); return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none' && !e.disabled; };
  document.querySelectorAll('[data-aegis]').forEach(e => e.removeAttribute('data-aegis'));
  if (sel && sel.u && sel.p) {            // the operator told us exactly which boxes to use
    let u, pw, b;
    try { u = document.querySelector(sel.u); pw = document.querySelector(sel.p); b = sel.s ? document.querySelector(sel.s) : null; } catch (e) { return {n: 0, badSelector: true}; }
    if (!u || !pw || !vis(u) || !vis(pw)) return {n: 0, selectorMissing: true};
    u.setAttribute('data-aegis', 'user'); pw.setAttribute('data-aegis', 'pw');
    const root = pw.form || pw.closest('main,section,form') || document.body;
    const btns = b ? [b] : [...root.querySelectorAll('button,input[type=submit],[role=button]')].filter(vis);
    const sb = b || btns.find(x => /log ?in|sign ?in|submit|masuk|continue|next|login/i.test(x.innerText || x.value || '')) || btns.find(x => (x.getAttribute('type') || 'submit') === 'submit');
    if (sb) sb.setAttribute('data-aegis', 'submit');
    return {n: 1, user: true, submit: !!sb, explicit: true};
  }
  const pws = [...document.querySelectorAll('input[type=password]')].filter(vis);
  if (pws.length !== 1) return {n: pws.length};
  const pw = pws[0];
  const textish = e => vis(e) && ['text', 'email', 'tel', 'search', 'number', ''].includes((e.getAttribute('type') || '').toLowerCase());
  const before = [...document.querySelectorAll('input')].filter(e => textish(e) && (e.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING));
  const hint = e => /user|e-?mail|login|account|name|id|username|emel|pengguna/i.test([e.name, e.id, e.placeholder, e.autocomplete, e.getAttribute('aria-label')].join(' '));
  const scope = pw.form || document;
  let cands = before.filter(e => scope === document || scope.contains(e));
  const u = cands.filter(hint).pop() || cands.pop();
  if (!u) return {n: 1, user: false};
  u.setAttribute('data-aegis', 'user'); pw.setAttribute('data-aegis', 'pw');
  const root = pw.form || pw.closest('main,section,form') || document.body;
  const btns = [...root.querySelectorAll('button,input[type=submit],[role=button]')].filter(vis);
  const b = btns.find(x => /log ?in|sign ?in|submit|masuk|continue|next|login/i.test(x.innerText || x.value || '')) || btns.find(x => (x.getAttribute('type') || 'submit') === 'submit');
  if (b) b.setAttribute('data-aegis', 'submit');
  return {n: 1, user: true, submit: !!b};
}"""

STATE_JS = """() => {
  const vis = e => { const r = e.getBoundingClientRect(), st = getComputedStyle(e); return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none'; };
  const dump = s => { const o = {}; try { for (let i = 0; i < Math.min(s.length, 60); i++) { const k = s.key(i); o[k] = String(s.getItem(k)).slice(0, 8000); } } catch (e) {} return o; };
  const alerts = [...document.querySelectorAll('[role=alert],[class*=error i],[class*=alert i],[class*=toast i],[class*=invalid i]')].filter(vis).map(e => (e.innerText || '').trim()).filter(Boolean).slice(0, 5).join(' | ');
  return {url: location.href, pw: [...document.querySelectorAll('input[type=password]')].filter(vis).length, alerts, text: (document.body ? document.body.innerText : '').slice(0, 20000),
          html: document.documentElement.outerHTML.slice(0, 300000), local: dump(localStorage), session: dump(sessionStorage)};
}"""

JWT = re.compile(r"^eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]{5,}$")
TOKEN_KEY = re.compile(r"(?i)token|jwt|auth|session|bearer")


def _storage_tokens(*stores: dict) -> list[str]:
    """Values in browser storage that look like a login token (JWT, or JSON holding one)."""
    out = []
    for st in stores:
        for k, v in st.items():
            v = (v or "").strip()
            cands = [v]
            if v.startswith("{"):
                try:
                    j = json.loads(v)
                    stack = [j]
                    while stack:
                        x = stack.pop()
                        if isinstance(x, dict):
                            stack += list(x.values())
                            cands += [y for kk, y in x.items() if isinstance(y, str) and TOKEN_KEY.search(kk)]
                        elif isinstance(x, list):
                            stack += x
                except ValueError:
                    pass
            for c in cands:
                if isinstance(c, str) and (JWT.match(c) or (TOKEN_KEY.search(k) and 20 <= len(c) <= 4000 and " " not in c and not c.startswith("{"))):
                    out.append(c)
    return list(dict.fromkeys(out))


class _Html:                       # lets _note_logout read a browser-rendered page
    def __init__(self, text):
        self.text, self.headers = text, {"content-type": "text/html"}


async def _login_browser(aud, cfg, acct, s: Session, note: str = "") -> Session:
    """Sign in through a real headless browser, so forms drawn by JavaScript work.

    Safety (enforced in the browser's request gate, not just by good manners):
    * every request is checked against ScopeGuard; out-of-scope hosts are aborted
    * writes (POST/PUT/PATCH/DELETE) are blocked EXCEPT while the single login submit is in flight, capped at 4, never to logout/delete/pay-style URLs
    * ONE submit per account - no retries, no guessing; a login form with 2+ password boxes (sign-up / change password) is never touched
    The password is typed into the page from memory and never logged; browser cookies and tokens are scrubbed from every output."""
    from . import jscrawl
    ok, why = jscrawl.available()
    if not ok:
        s.detail = "browser login not possible: " + why
        return s
    g, host = aud.g, urlparse(aud.base).hostname
    candidates = [cfg.login_url] if cfg.login_url else [aud.base + p for p in LOGIN_PATHS] + [aud.base + "/"]
    stats = {"writes": 0, "blocked_writes": 0, "oos": 0}
    phase = {"submit": False}
    secrets = cfg.secrets()
    try:
        async with jscrawl.async_playwright() as pw:
            browser = await jscrawl._launch(pw)
            try:
                ctx = await browser.new_context(ignore_https_errors=cfg.allow_invalid_tls, user_agent=jscrawl.crawler_ua())

                async def gate(route):
                    req = route.request
                    p = urlparse(req.url)
                    if p.scheme in ("data", "blob", "about"):
                        return await route.continue_()
                    if req.resource_type in ("image", "font", "media"):
                        return await route.abort()
                    if p.scheme not in ("http", "https") or not p.hostname or not g.host_allowed(p.hostname):
                        stats["oos"] += 1
                        return await route.abort()
                    if req.method not in ("GET", "HEAD", "OPTIONS"):
                        if phase["submit"] and stats["writes"] < 4 and not crawler.UNSAFE_URL.search(req.url):
                            stats["writes"] += 1
                            return await route.continue_()
                        stats["blocked_writes"] += 1
                        return await route.abort()
                    if crawler.UNSAFE_URL.search(req.url) and req.is_navigation_request():
                        return await route.abort()
                    return await route.continue_()

                await ctx.route("**/*", gate)
                page = await ctx.new_page()
                found, login_page = None, ""
                for u in candidates[:7]:
                    try:
                        g.check_url(u, "auth")
                        await g.throttle()
                        await page.goto(u, wait_until="networkidle", timeout=20000)
                    except ScopeError:
                        raise
                    except Exception:
                        continue
                    try:
                        await page.wait_for_selector("input[type=password]", state="visible", timeout=6000)
                    except Exception:
                        pass
                    sel = {"u": cfg.user_selector, "p": cfg.pass_selector, "s": cfg.submit_selector}
                    try:
                        await page.wait_for_selector(cfg.pass_selector, state="visible", timeout=6000) if cfg.pass_selector else None
                    except Exception:
                        pass
                    info = await page.evaluate(FIND_FIELDS_JS, sel)
                    if info.get("n", 0) >= 1:
                        found, login_page = info, u
                        break
                if not found:
                    if cfg.user_selector and cfg.pass_selector:
                        s.detail = note + f"the boxes you named ({cfg.user_selector} and {cfg.pass_selector}) were not found/visible on " + (cfg.login_url or "the login pages tried") + ". Check the ids, or the login page address."
                        return s
                    s.detail = note + "no password box appeared on " + (cfg.login_url or "the common login paths") + " even after the page's JavaScript ran. Give the exact login page address or use a session cookie."
                    return s
                if found.get("n") != 1:
                    s.detail = note + f"the page shows {found['n']} password boxes (sign-up or change-password form) - AEGIS never touches those. Give the plain login page address."
                    return s
                if not found.get("user"):
                    s.detail = note + "a password box was found but no username box before it"
                    return s
                s.login_page = login_page
                pre = {c["name"]: c["value"] for c in await ctx.cookies()}
                s.pre_cookies = dict(pre)
                await page.fill("[data-aegis=user]", acct.username)
                await page.fill("[data-aegis=pw]", acct.password)
                phase["submit"] = True
                if found.get("submit"):
                    await page.click("[data-aegis=submit]", timeout=8000)
                else:
                    await page.press("[data-aegis=pw]", "Enter")
                try:
                    await page.wait_for_load_state("networkidle", timeout=15000)
                except Exception:
                    pass
                await asyncio.sleep(1.5)
                phase["submit"] = False
                st = await page.evaluate(STATE_JS)
                cookies = await ctx.cookies()
            finally:
                await browser.close()
    except ScopeError as e:
        s.detail = f"login refused by scope: {e}"
        return s
    except Exception as e:
        s.detail = note + f"browser login failed: {type(e).__name__}: {str(e)[:160]}"
        return s
    finally:
        s.detail = scrub(s.detail, secrets)

    return _adopt(s, host, st, cookies, pre, stats, secrets, note)

def _adopt(s: Session, host, st, cookies, pre, stats, secrets, note, manual: bool = False) -> Session:
    """Turn what a browser login produced (cookies, storage, final page) into a Session. Conservative: unsure = NOT logged in."""
    s.storage = {"local": st["local"], "session": st["session"]}
    tokens = _storage_tokens(st["local"], st["session"])
    new_cookies = [c for c in cookies if pre.get(c["name"]) != c["value"]]
    s.extra_secrets = [c["value"] for c in new_cookies if len(c["value"]) >= 8] + tokens
    for c in new_cookies:
        s.login_set_cookies.append(f"{c['name']}={c['value']}; Path={c['path']}" + ("; Secure" if c["secure"] else "") + ("; HttpOnly" if c["httpOnly"] else "")
                                   + (f"; SameSite={c['sameSite']}" if c.get("sameSite") and c["sameSite"] != "None" else "; SameSite=None" if c.get("sameSite") == "None" else ""))
    for c in cookies:
        s.client.cookies.set(c["name"], c["value"], domain=(c["domain"] or host).lstrip("."), path=c["path"])
    jwt = next((t for t in tokens if JWT.match(t)), "")
    if jwt:
        s.client.headers["Authorization"] = "Bearer " + jwt
        s.token = jwt
    s.landing = crawler.normalise(st["url"])
    why = f" (browser: {stats['blocked_writes']} stray write requests blocked, {stats['oos']} out-of-scope requests blocked)" if (stats["blocked_writes"] or stats["oos"]) else ""
    if not manual and FAILED.search(st["alerts"] + " " + st["text"][:6000]):
        s.detail = note + "the site answered with a login-failure message (wrong username/password, or the account is locked). AEGIS made one attempt only and stopped." + why
        return s
    if st["pw"] and manual:
        s.detail = note + "a password box is still visible on the page, so it does not look logged in. Log in fully, then press the green button." + why
        return s
    if st["pw"]:
        s.detail = note + "after submitting, the login form is still shown" + (f" with this message: {st['alerts'][:120]}" if st["alerts"] else "") + " - login not accepted. AEGIS made one attempt only and stopped." + why
        return s
    if not (new_cookies or tokens):
        s.detail = note + "the form went away but no session cookie or token was issued, so a login could not be confirmed. Authenticated checks were NOT run for this account." + why
        return s
    s.ok = True
    kinds = ", ".join(x for x, y in (("session cookie", new_cookies), ("token in browser storage", tokens)) if y)
    who = "login done by you in a visible browser" if manual else "login accepted by the real browser"
    s.detail = note + f"{who} ({kinds} issued; landed on {s.landing}). " + ("A log-out control is visible." if LOGOUT.search(st["text"]) else "No log-out control seen.") + why
    _note_logout(s, _Html(st["html"]), s.landing)
    if jwt:
        s.detail += " Bearer token taken from browser storage and used for API requests."
    s.detail = scrub(s.detail, secrets + s.extra_secrets)
    return s

MANUAL_BUTTON_JS = """(() => { if (window.top !== window) return;
  const mk = () => { if (document.getElementById('aegis-done')) return; const b = document.createElement('button'); b.id = 'aegis-done';
    b.textContent = 'AEGIS: I am logged in - continue the scan';
    b.style.cssText = 'position:fixed;z-index:2147483647;right:16px;bottom:16px;padding:14px 18px;background:#16a34a;color:#fff;font:600 15px system-ui,sans-serif;border:0;border-radius:10px;box-shadow:0 4px 16px rgba(0,0,0,.45);cursor:pointer';
    b.onclick = () => window.__aegis_done(); (document.body || document.documentElement).appendChild(b); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mk); else mk(); setInterval(mk, 1500); })()"""


async def _login_manual(aud, cfg, acct, s: Session) -> Session:
    """The PERSON logs in, in a real visible Chrome/Edge window (so CAPTCHA, MFA, SSO and odd forms all work), then presses a green
    button. AEGIS never sees or types a password: it only takes over the resulting session cookies and storage of in-scope sites."""
    import os
    import sys
    from . import jscrawl
    ok, why = jscrawl.available()
    if not ok:
        s.detail = "manual login not possible: " + why
        return s
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        s.detail = "manual login needs a screen: run AEGIS on your own computer (the dashboard from the Windows launcher), not on GitHub Actions or a server."
        return s
    g, host = aud.g, urlparse(aud.base).hostname
    start = cfg.login_url or aud.base + "/"
    try:
        g.check_url(start, "auth")
    except ScopeError as e:
        s.detail = f"login page refused by scope: {e}"
        return s
    inscope = lambda h: bool(h) and g.host_allowed(h.lstrip("."))          # noqa: E731
    done, closed = asyncio.Event(), asyncio.Event()

    async def _cb(*_a):
        done.set()
    try:
        async with jscrawl.async_playwright() as pw:
            browser = await jscrawl._launch(pw, headless=False)
            try:
                browser.on("disconnected", lambda *_: closed.set())
                ctx = await browser.new_context(no_viewport=True)
                await ctx.expose_function("__aegis_done", _cb)
                await ctx.add_init_script(MANUAL_BUTTON_JS)
                page = await ctx.new_page()
                try:
                    await page.goto(start, wait_until="domcontentloaded", timeout=30000)
                except Exception:
                    pass                                                       # the person can type the address themselves
                pre = {c["name"]: c["value"] for c in await ctx.cookies() if inscope(c["domain"])}
                s.pre_cookies, s.login_page = dict(pre), start
                waiters = [asyncio.ensure_future(done.wait()), asyncio.ensure_future(closed.wait())]
                await asyncio.wait(waiters, timeout=cfg.manual_wait, return_when=asyncio.FIRST_COMPLETED)
                for w in waiters:
                    w.cancel()
                if not done.is_set():
                    s.detail = ("the browser window was closed before the green button was pressed" if closed.is_set()
                                else f"no login within {cfg.manual_wait // 60} minutes (the green 'I am logged in' button was not pressed)") + ". Authenticated checks were NOT run."
                    return s
                st = None
                for pg in reversed(ctx.pages):                                  # the most recent page that belongs to the client's site
                    try:
                        if inscope(urlparse(pg.url).hostname or ""):
                            st = await pg.evaluate(STATE_JS)
                            break
                    except Exception:
                        continue
                cookies = [c for c in await ctx.cookies() if inscope(c["domain"])]
            finally:
                await browser.close()
    except Exception as e:
        s.detail = f"manual login failed: {type(e).__name__}: {str(e)[:160]}"
        return s
    if st is None:
        s.detail = "no tab of the client's site was open when the button was pressed (you were on another site). Go back to the site, then press the button."
        return s
    return _adopt(s, host, st, cookies, pre, {"blocked_writes": 0, "oos": 0}, [], "", manual=True)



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
    if logout_seen and not _pick_login_form(crawler.parse_html(home.text[:300_000]).forms if home is not None else []) and not still_login:
        return True, "login accepted (a log-out control is visible and the login form is gone). The session identifier was NOT renewed by the login (session fixation risk)."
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
    for sc in list(s.login_set_cookies) + list(s.page_set_cookies):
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
    reported = {f.rule_id.split(":")[2] for f in out}
    try:
        jar = list(s.client.cookies.jar)
    except Exception:
        jar = []
    for c in jar:                                     # cookies issued before the password was sent (login page) or by any earlier response in this session
        if c.name in reported or not re.search(r"(?i)sess|auth|token|sid|jwt|login|remember", c.name):
            continue
        issues = [i for i, bad in (("Secure", https and not c.secure), ("HttpOnly", not c.has_nonstandard_attr("HttpOnly")), ("SameSite", not c.has_nonstandard_attr("SameSite"))) if bad]
        if issues:
            out.append(Finding(title=f"Session cookie '{c.name}' is missing {'/'.join(issues)}", category="session-management",
                               severity="high" if ("Secure" in issues or "HttpOnly" in issues) else "medium", asset=aud.host, source="aegis-auth", url=s.login_page,
                               evidence=f"Cookie {c.name}=… in the signed-in session lacks: {', '.join(issues)}.", confidence="high", verification=CONF,
                               cwe=["CWE-614" if "Secure" in issues else "CWE-1004"], rule_id=f"auth:cookie:{c.name}:{'-'.join(issues)}",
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
        anon = _new_client(verify=not aud.auth_cfg.allow_invalid_tls)          # a fresh cookie-less visitor for every page, so one request cannot log the next one in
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
    replay = _new_client(old_headers, verify=not aud.auth_cfg.allow_invalid_tls)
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
