"""Rate-limit / brute-force protection test (profile: advanced, needs explicit operator approval).

Safe by construction:
  * Burst test: at most BURST (default 30) GET requests to the home page in one short burst. Looks for 429/503, Retry-After or
    X-RateLimit-* headers. The burst deliberately exceeds the normal scope throttle, which is why the profile is `advanced`.
  * Login test: finds a login form on the home page and submits at most LOGIN_TRIES (default 8) attempts with a random,
    non-existent username and a random password. No real account can be locked out; no credential list is used.
Both honour scope (every URL goes through ScopeGuard.check_url).
"""
from __future__ import annotations

import asyncio
import re
import secrets
from urllib.parse import urljoin

from ..models import Verification as V

BURST = 30
LOGIN_TRIES = 8
RL_HEADERS = ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "ratelimit-limit", "ratelimit-remaining", "x-rate-limit-limit")
FORM = re.compile(r"(?is)<form\b([^>]*)>(.*?)</form>")
CAPTCHA = re.compile(r"(?i)g-recaptcha|h-captcha|cf-turnstile|captcha")


async def check_burst(a):
    a.g.require_profile("advanced")
    url = a.base + "/"
    a.g.check_url(url)

    async def one():
        try:
            r = await a.client.get(url, follow_redirects=False)
            return r.status_code, {k.lower() for k in r.headers.keys()}
        except Exception:
            return 0, set()
    res = await asyncio.gather(*(one() for _ in range(BURST)))
    codes = [c for c, _ in res]
    hdrs = set().union(*(h for _, h in res))
    limited = sum(1 for c in codes if c in (429, 503))
    rl_headers = sorted(h for h in hdrs if h in RL_HEADERS)
    a.assets.append({"type": "ratelimit_burst", "value": url, "requests": BURST, "limited": limited, "headers": rl_headers})
    if limited == 0 and not rl_headers and sum(1 for c in codes if c) >= BURST * 0.8:
        a.add(title="No request rate limiting observed", category="rate-limiting", severity="low", url=url,
              evidence=f"{BURST} requests in one burst: no HTTP 429/503, no rate-limit headers (statuses: {sorted(set(codes))})",
              confidence="medium", verification=V.LIKELY.value, cwe=["CWE-770"], rule_id="ratelimit:none-burst",
              impact="Without throttling, bots can scrape, brute-force or overload the site. A CDN/WAF in front may still limit at higher volumes.",
              remediation="Add rate limiting at the edge (Cloudflare rule, nginx limit_req) and per-IP/per-account limits on login and APIs.")


async def check_login(a):
    a.g.require_profile("advanced")
    html = a.home_text or ""
    form = None
    for attrs, inner in FORM.findall(html):
        if re.search(r"""type=["']?password""", inner, re.I):
            form = (attrs, inner)
            break
    if not form and a.auth_cfg and a.auth_cfg.login_mode == "json" and a.auth_cfg.login_url:
        return await _check_json_login(a)
    if not form:
        a.assets.append({"type": "ratelimit_login", "value": "no login form on home page"})
        return
    attrs, inner = form
    m = re.search(r"""action=["']([^"']*)["']""", attrs, re.I)
    action = urljoin(a.base + "/", m.group(1)) if m and m.group(1) else a.base + "/"
    a.g.check_url(action)
    names = re.findall(r"""<input\b[^>]*\bname=["']([^"']+)["'][^>]*>""", inner, re.I)
    pw = next((n for n in names if re.search(r"pass|pwd|^pw$", n, re.I)), None)
    user = next((n for n in names if re.search(r"user|email|login|log", n, re.I) and n != pw), None)
    if not pw or not user:
        a.assets.append({"type": "ratelimit_login", "value": action, "note": "could not identify user/password fields"})
        return
    codes, locked, captcha = [], False, False
    for _ in range(LOGIN_TRIES):
        data = {user: f"aegis-{secrets.token_hex(4)}@example.invalid", pw: secrets.token_urlsafe(12)}
        a.g.check_url(action)
        await a.g.throttle()
        try:
            r = await a.client.post(action, data=data, follow_redirects=False)
        except Exception:
            break
        codes.append(r.status_code)
        if r.status_code in (429, 423) or re.search(r"(?i)too many|locked|try again later|temporarily", r.text[:5000]):
            locked = True
            break
        if CAPTCHA.search(r.text[:20000]):
            captcha = True
    a.assets.append({"type": "ratelimit_login", "value": action, "attempts": len(codes), "locked_or_limited": locked, "captcha": captcha})
    if len(codes) >= LOGIN_TRIES and not locked and not captcha:
        a.add(title="Login form shows no lockout or throttling after repeated failed attempts", category="rate-limiting", severity="medium", url=action,
              evidence=f"{len(codes)} failed logins with a random non-existent user: statuses {sorted(set(codes))}; no 429/lockout message/CAPTCHA seen",
              confidence="medium", verification=V.LIKELY.value, cwe=["CWE-307"], rule_id="ratelimit:login",
              impact="Attackers can guess passwords or reuse leaked credentials (credential stuffing) at high speed.",
              remediation="Limit attempts per account and per IP, add progressive delays or CAPTCHA, enable MFA, and alert on repeated failures.")


async def _check_json_login(a):
    """Same test for an API login (JSON): repeated failed logins with a random non-existent user."""
    cfg = a.auth_cfg
    url = cfg.login_url
    codes, locked = [], False
    for _ in range(LOGIN_TRIES):
        body = {cfg.json_user_key: f"aegis-{secrets.token_hex(4)}@example.invalid", cfg.json_pass_key: secrets.token_urlsafe(12)}
        a.g.check_url(url)
        await a.g.throttle()
        try:
            r = await a.client.post(url, json=body, follow_redirects=False)
        except Exception:
            break
        codes.append(r.status_code)
        if r.status_code in (429, 423) or re.search(r"(?i)too many|locked|try again later|temporarily", r.text[:5000]):
            locked = True
            break
    a.assets.append({"type": "ratelimit_login", "value": url, "attempts": len(codes), "locked_or_limited": locked, "mode": "json"})
    if len(codes) >= LOGIN_TRIES and not locked:
        a.add(title="Login API shows no lockout or throttling after repeated failed attempts", category="rate-limiting", severity="medium", url=url,
              evidence=f"{len(codes)} failed logins with a random non-existent user: statuses {sorted(set(codes))}; no 429/lockout message seen",
              confidence="medium", verification=V.LIKELY.value, cwe=["CWE-307"], rule_id="ratelimit:login",
              impact="Attackers can guess passwords or reuse leaked credentials (credential stuffing) at high speed.",
              remediation="Limit attempts per account and per IP, add progressive delays or CAPTCHA, enable MFA, and alert on repeated failures.")
