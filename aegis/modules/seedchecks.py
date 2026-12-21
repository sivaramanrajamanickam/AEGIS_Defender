"""Per-endpoint checks that run on every endpoint AEGIS knows (crawled, described by the site's OpenAPI file, or given by the operator),
not only on the home page: CORS policy, header quality, personal/secret data in answers, 'declares authentication but answers anyone', and missing throttling on sign-in-like POSTs.
Everything is GET (or a handful of harmless POSTs with random values, approved write tests only) and honours scope."""
from __future__ import annotations

import asyncio
import json
import re
import secrets
from urllib.parse import urlparse

from ..models import Finding, Verification as V
from ..scope import ScopeError
from . import apiexpo

CONF, LIKELY = V.CONFIRMED.value, V.LIKELY.value
RL_HEADERS = ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "ratelimit-limit", "ratelimit-remaining", "x-rate-limit-limit")
PRIVATE_IP = re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
INTERNAL_HOST = re.compile(r"(?i)\b[a-z0-9-]+\.(internal|corp|local|intranet|lan)\b")
HTTP_URL = re.compile(r"\"http://(?!localhost|127\.)[a-z0-9.-]+\.[a-z]{2,}[^\"]*\"", re.I)
PHONE = re.compile(r"\+?\d[\d\s().-]{8,}\d")


def _urls(res, cap=14):
    out = []
    for u in list(sorted(getattr(res, "api_urls", ()))) + sorted(res.pages):
        k = u.split("?")[0]
        if k not in [x.split("?")[0] for x in out]:
            out.append(u)
    return out[:cap]


def _mk(aud, title, sev, url, rule, ev, conf="high", ver=CONF, cwe=None, impact="", fix="", cat="config"):
    return Finding(title=title, category=cat, severity=sev, asset=aud.host, source="aegis-endpoint", url=url, rule_id=rule, confidence=conf, verification=ver, cwe=cwe or [], evidence=ev, impact=impact, remediation=fix)


async def cors_paths(aud, client, res) -> list[Finding]:
    out = []
    host = aud.host
    for u in _urls(res):
        path = urlparse(u).path
        seen = set()
        for kind, origin in (("reflect", "https://aegis-evil.example"), ("null", "null"), ("suffix", f"https://evil-{host}"), ("prefix", f"https://{host}.aegis-evil.example")):
            try:
                r = await aud.get(u, client=client, headers={"Origin": origin})
            except ScopeError:
                break
            if r is None:
                continue
            acao, acac = r.headers.get("access-control-allow-origin", ""), r.headers.get("access-control-allow-credentials", "").lower() == "true"
            if acao == "*" and "wild" not in seen:
                seen.add("wild")
                out.append(_mk(aud, f"CORS wildcard on {path}" + (" with credentials flag" if acac else ""), "medium" if acac else "low", u, f"cors:wildcard{'-creds' if acac else ''}:{path}",
                               f"Origin: {origin} -> ACAO: *" + ("; ACAC: true" if acac else ""), cwe=["CWE-942"], cat="cors",
                               impact="Any website can read this response from a visitor's browser.", fix="Allow an explicit list of origins; never '*' on routes with non-public data."))
            elif acao == origin and origin != "null" and kind not in seen:
                seen.add(kind)
                out.append(_mk(aud, f"CORS accepts a hostile origin on {path} ({kind} match)" + (" with credentials" if acac else ""), "high" if acac else "low", u, f"cors:{kind}{'-creds' if acac else ''}:{path}",
                               f"Origin: {origin} -> ACAO: {acao}" + ("; ACAC: true" if acac else ""), cwe=["CWE-942"], cat="cors",
                               impact="A hostile website can read this endpoint's answers on behalf of a signed-in visitor." if acac else "A hostile website can read this endpoint.",
                               fix="Compare Origin against an exact allow-list (full origin match, not suffix/prefix/contains) and add Vary: Origin."))
            elif acao == "null" and origin == "null" and "null" not in seen:
                seen.add("null")
                out.append(_mk(aud, f"CORS accepts the 'null' origin on {path}" + (" with credentials" if acac else ""), "high" if acac else "low", u, f"cors:null{'-creds' if acac else ''}:{path}",
                               "Origin: null -> ACAO: null" + ("; ACAC: true" if acac else ""), cwe=["CWE-942"], cat="cors",
                               impact="Sandboxed pages and local files can read this endpoint's answers.", fix="Never allow 'null'; use an exact allow-list."))
    return out


async def page_headers(aud, client, res) -> list[Finding]:
    out = []
    for u in _urls(res):
        path = urlparse(u).path
        r = await aud.get(u, client=client)
        if r is None or r.status_code >= 500:
            continue
        h = {k.lower(): v for k, v in r.headers.items()}
        csp = h.get("content-security-policy", "")
        if csp and re.search(r"(script-src|default-src)[^;]*'unsafe-inline'", csp) and not re.search(r"(script-src|default-src)[^;]*'(nonce-|sha\d+-)", csp):
            out.append(_mk(aud, f"CSP allows inline scripts on {path}", "medium", u, f"hdr:csp-unsafe-inline:{path}", "Content-Security-Policy contains 'unsafe-inline' for scripts", cwe=["CWE-693"], impact="The policy no longer stops injected inline scripts (XSS).", fix="Remove 'unsafe-inline'; use nonces or hashes for the scripts you need."))
        rp = h.get("referrer-policy", "")
        if rp and re.search(r"(?i)(^|,\s*)(unsafe-url|no-referrer-when-downgrade)\s*(,|$)", rp) and not re.search(r"(?i)strict-origin|same-origin|no-referrer\s*$", rp.split(",")[-1]):
            out.append(_mk(aud, f"Referrer-Policy leaks full URLs on {path}", "low", u, f"hdr:referrer-policy-unsafe:{path}", f"Referrer-Policy: {rp}", cwe=["CWE-200"], impact="Full URLs (with tokens/IDs in them) are sent to other sites.", fix="Use strict-origin-when-cross-origin or no-referrer."))
        m = re.search(r"max-age=(\d+)", h.get("strict-transport-security", ""))
        if m and int(m.group(1)) < 15552000:
            out.append(_mk(aud, f"HSTS lifetime is short on {path}", "low", u, f"hdr:hsts-short:{path}", f"Strict-Transport-Security: max-age={m.group(1)} (under 180 days)", cwe=["CWE-319"], impact="Browsers forget to insist on HTTPS soon.", fix="Use max-age of at least 15552000 (preferably 31536000) with includeSubDomains."))
        if "html" in h.get("content-type", "") or "json" in h.get("content-type", ""):
            if "permissions-policy" not in h and "feature-policy" not in h and r.status_code < 400:
                out.append(_mk(aud, f"No Permissions-Policy on {path}", "info", u, f"hdr:permissions-policy-missing:{path}", "Permissions-Policy header absent", cwe=["CWE-693"], impact="Browser features (camera, microphone, geolocation) are not explicitly restricted.", fix="Send a Permissions-Policy that disables features the page does not use."))
    return out


async def sensitive_responses(aud, client, res) -> list[Finding]:
    out = []
    for u in sorted(getattr(res, "api_urls", ()))[:20]:
        path = urlparse(u).path
        r = await aud.get(u, client=client)
        if r is None or r.status_code != 200:
            continue
        body = r.text[:200_000]
        if not ("json" in r.headers.get("content-type", "") or body.lstrip().startswith(("{", "["))):
            continue
        facts = []
        if apiexpo.SENSITIVE_KEY.search(body):
            facts.append("a secret-looking field (password/key/token/hash)")
        if len(set(apiexpo.EMAIL.findall(body))) >= 1:
            facts.append("e-mail address(es)")
        if PRIVATE_IP.search(body):
            facts.append("private network address(es)")
        if INTERNAL_HOST.search(body):
            facts.append("internal host name(s)")
        if HTTP_URL.search(body):
            facts.append("insecure http:// third-party URL(s)")
        if re.search(r"\"(phone|mobile|tel)[\w]*\"\s*:\s*\"[^\"]{6,}\"", body, re.I) or re.search(r"\"(ssn|national_id|nric|iban|card[_-]?number)[\w]*\"\s*:", body, re.I):
            facts.append("phone / national-ID / payment fields")
        if facts:
            out.append(_mk(aud, f"Answer of {path} contains " + ", ".join(facts[:3]), "high" if ("secret" in facts[0] or "national" in facts[0]) else "medium", u, f"api:sensitive:{path}",
                           f"GET {path} -> 200 without credentials; contains {', '.join(facts)} (values not stored)", conf="medium", ver=LIKELY, cwe=["CWE-200", "CWE-359"], cat="api-exposure",
                           impact="Personal data, secrets or internal layout are readable by anyone who can call this endpoint.", fix="Return only the fields the caller may see; remove secrets and internal addresses from responses; require authentication and object-level authorisation."))
    return out


async def anon_openapi(aud, client, res) -> list[Finding]:
    """The site publishes an OpenAPI file that says an operation needs authentication; call it with no credentials. Optional security ({} alternative) is ignored on purpose."""
    out = []
    for sp in ("/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs", "/api/openapi.json", "/docs/openapi.json"):
        r = await aud.get(aud.base + sp, client=client)
        if r is None or r.status_code != 200 or "json" not in r.headers.get("content-type", "").lower():
            continue
        try:
            spec = r.json()
            paths = spec["paths"]
        except Exception:
            continue
        gsec = spec.get("security") or []
        n = 0
        for pth, ops in paths.items():
            op = ops.get("get") if isinstance(ops, dict) else None
            if isinstance(op, dict):
                from . import crawler as _c
                u0 = aud.base + re.sub(r"\{[^}]+\}", "1", pth)
                if not _c.UNSAFE_URL.search(u0) and len(res.api_urls) < 60:
                    res.api_urls.add(u0)                      # described GET endpoints join the per-endpoint checks
            if not isinstance(op, dict) or "{" in pth:
                continue
            sec = op.get("security", gsec)
            if not sec or any(not s for s in sec):         # nothing declared, or an empty alternative = optional by design
                continue
            u = aud.base + pth
            from . import crawler
            if crawler.UNSAFE_URL.search(u) or n >= 15:
                continue
            n += 1
            rr = await aud.get(u, client=client)
            if rr is None or rr.status_code != 200 or "json" not in rr.headers.get("content-type", "").lower() or not rr.content.strip():
                continue
            out.append(_mk(aud, f"{pth} declares authentication in the API description but answers anyone", "high", u, f"access:api-anon-declared:{pth}",
                           f"The OpenAPI description requires {', '.join(k for s in sec for k in s)} for GET {pth}; the request with no credentials returned HTTP 200 JSON ({len(rr.content)} bytes).",
                           cwe=["CWE-306", "CWE-862"], cat="access-control", impact="Data that is meant to be protected is readable without an account.", fix="Enforce the declared security in the code of the endpoint, and test it without credentials."))
        break
    return out


async def post_throttle(aud, client, res, label="anonymous", tries=12) -> list[Finding]:
    """Sign-in / reset / one-time-code POST endpoints given by the operator: 12 attempts with random values. No limit, no 429, no rate-limit headers = missing throttling."""
    out = []
    cfg = getattr(aud, "auth_cfg", None)
    if not (cfg and getattr(cfg, "write_approved", False)):
        return out
    aud.g.require_profile("advanced")
    for f in res.forms:
        if f["method"] != "post" or f.get("id") != "seed":
            continue
        key = f["action_url"]
        path = urlparse(key).path
        if not re.search(r"(?i)login|signin|auth|reset|forgot|otp|verify|token|code|password", path):
            continue
        fields = [x["name"] for x in f["inputs"] if x["name"]]
        if not fields:
            continue
        codes, hdrs = [], set()
        for _ in range(tries):
            body = {k: secrets.token_hex(4) for k in fields}
            try:
                aud.g.check_url(key)
                r = await client.post(key, json=body, follow_redirects=False)
            except ScopeError:
                break
            except Exception:
                continue
            codes.append(r.status_code)
            hdrs |= {k.lower() for k in r.headers.keys()} & set(RL_HEADERS)
            if r.status_code in (429, 423):
                break
        if len(codes) >= tries and not any(c in (429, 423, 503) for c in codes) and not hdrs:
            out.append(_mk(aud, f"No throttling on {path}: {tries} wrong attempts in a row were all processed", "medium", key, f"ratelimit:login:{path}",
                           f"{tries} POSTs with random values to {path} -> statuses {sorted(set(codes))}; no 429/423, no Retry-After or rate-limit headers.", conf="medium", ver=LIKELY, cwe=["CWE-307", "CWE-770"], cat="rate-limiting",
                           impact="Passwords, reset codes and one-time codes can be guessed by automated attempts.", fix="Limit attempts per account and per address (429 with Retry-After), add lockout/back-off and CAPTCHA after repeated failures."))
    return out


COMMON_PARAMS = ["q", "search", "query", "s", "keyword", "id", "name", "page", "file", "path", "url", "redirect", "next", "return", "callback", "lang", "filter", "category", "cat", "sort", "type", "view", "template", "content", "message", "msg", "host", "domain", "ref", "src", "feed", "data", "code", "user", "order", "product", "item", "format", "to", "target"]


async def guess_params(aud, client, res, cap_pages=14, cap_params=8) -> int:
    """Pages whose parameters are not written in any link or form (search boxes built in script, hidden handlers): try common names with a harmless marker.
    A name counts only if the page ANSWERS DIFFERENTLY with it (marker echoed, or a different page body than without) - then the normal probes are run on it.
    Bounded: <= cap_pages pages x ~40 names, GET only, scope-throttled."""
    added = 0
    pages = []
    seen = set()
    for u in sorted(res.pages):
        k = u.split("?")[0]
        if k in seen or re.search(r"(?i)\.(css|js|png|jpe?g|gif|svg|ico|woff2?|pdf|zip)$", k):
            continue
        from . import crawler as _c
        if _c.UNSAFE_URL.search(k):
            continue
        seen.add(k)
        pages.append(k)
    for k in pages[:cap_pages]:
        have = set(res.params.get(k, ()))
        try:
            base = await aud.get(k, client=client)
            if base is None or base.status_code >= 400 or "html" not in base.headers.get("content-type", "") + ("html" if base.text[:20].lstrip().startswith("<") else ""):
                continue
            found = 0
            for nm in COMMON_PARAMS:
                if nm in have or found >= cap_params:
                    continue
                tag = "aeg" + secrets.token_hex(3)
                r = await aud.get(f"{k}?{nm}={tag}", client=client)
                if r is None or r.status_code >= 500:
                    continue
                echoed = tag in r.text[:300_000]
                differs = abs(len(r.content) - len(base.content)) > 40 and r.status_code == base.status_code
                if echoed or differs:
                    res.params[k].add(nm)
                    found += 1
                    added += 1
        except ScopeError:
            continue
        except Exception:
            continue
    return added
