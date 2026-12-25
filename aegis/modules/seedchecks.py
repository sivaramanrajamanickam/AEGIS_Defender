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
from . import apiexpo, crawler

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
        if apiexpo.SENSITIVE_KEY.search(apiexpo.without_public_keys(body)):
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


COMMON_PARAMS = ["action", "q", "search", "query", "s", "keyword", "id", "name", "page", "file", "path", "url", "redirect", "next", "return", "callback", "lang", "filter", "category", "cat", "sort", "type", "view", "template", "content", "message", "msg", "host", "domain", "ref", "src", "feed", "data", "code", "user", "order", "product", "item", "format", "to", "target"]


async def guess_params(aud, client, res, cap_pages=40, cap_params=8) -> int:
    """Pages whose parameters are not written in any link or form (search boxes built in script, hidden handlers): try common names with a harmless marker.
    A name counts only if the page ANSWERS DIFFERENTLY with it (marker echoed, or a different page body than without) - then the normal probes are run on it.
    All names go into ONE request first; only a page that reacts to it is asked name by name. Pages that differ only in a number are one page.
    Bounded: <= cap_pages pages, GET only, scope-throttled."""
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
        shape = re.sub(r"\d+", "0", k)
        if shape in seen and shape != k:
            continue
        seen.add(shape)
        pages.append(k)
    pages.sort(key=lambda k: not re.search(r"(?i)search|find|preview|view|show|load|fetch|filter|list|report|export|download", k))
    for k in pages[:cap_pages]:
        have = set(res.params.get(k, ()))
        try:
            base = await aud.get(k, client=client)
            if base is None or base.status_code >= 500 or ("html" not in base.headers.get("content-type", "") and not base.text[:20].lstrip().startswith("<")):
                continue
            found = 0
            tags = {nm: "aeg" + secrets.token_hex(3) for nm in COMMON_PARAMS if nm not in have}
            allr = await aud.get(k + "?" + "&".join(f"{a}={b}" for a, b in tags.items()), client=client)
            if allr is not None and allr.status_code == base.status_code and abs(len(allr.content) - len(base.content)) <= 40 and not any(t in allr.text[:300_000] for t in tags.values()):
                continue
            for nm in COMMON_PARAMS:
                if nm in have or found >= cap_params:
                    continue
                tag = "aeg" + secrets.token_hex(3)
                r = await aud.get(f"{k}?{nm}={tag}", client=client)
                if r is None or r.status_code >= 500:
                    continue
                echoed = tag in r.text[:300_000]
                differs = abs(len(r.content) - len(base.content)) > 40 or (r.status_code != base.status_code and r.status_code < 400 <= base.status_code)
                if echoed or differs:
                    res.params[k].add(nm)
                    found += 1
                    added += 1
        except ScopeError:
            continue
        except Exception:
            continue
    return added


IDOR_PATH = re.compile(r"(?i)order|invoice|account|user|profile|ticket|booking|receipt|document|message|thread|wishlist|draft|download|export|report|track")
IDOR_PARAM = re.compile(r"(?i)^(id|[a-z_]*_id|uid|oid|ref|number|no|order|invoice|ticket|booking|tracking_id)$")


def _people(page: str) -> set:
    """E-mail addresses and telephone numbers that stand in the visible text of a page."""
    t = re.sub(r"(?is)<(script|style|nav|footer|header)\b.*?</\1>|<[^>]+>", " ", page)
    return {m.lower() for m in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", t)} | {re.sub(r"\D", "", m) for m in re.findall(r"(?<![\w-])\+\d[\d ()-]{7,16}\d(?!\w)", t)}


async def idor_enumeration(aud, client, res, label="anonymous") -> list[Finding]:
    """Crawled links show an object-id parameter with several different values (order_tracking?id=ORD-1, ORD-2...) on a page about private-looking things:
    check that each value answers with different, real content for THIS session. That is only a reason for a human to check ownership: AEGIS cannot know whose record it is."""
    out = []
    groups = {}
    for u in res.pages:
        from urllib.parse import parse_qsl
        p = urlparse(u)
        if not IDOR_PATH.search(p.path):
            continue
        for k, v in parse_qsl(p.query):
            if IDOR_PARAM.match(k):
                groups.setdefault((p.path, k), set()).add(v)
    for (path, k), vals in groups.items():
        if len(vals) < 2:
            continue
        bodies = {}
        for v in sorted(vals)[:4]:
            r = await aud.get(f"{aud.base}{path}?{k}={v}", client=client)
            if r is not None and r.status_code == 200 and len(r.content) > 50 and not re.search(r"(?i)type=[\"']?password", r.text[:100_000]):
                bodies[v] = r.text[:100_000]
        if label == "anonymous" and len(bodies) >= 2:                 # no login at all, and each number shows another person: then nobody has to decide whose record it is
            own = {v: _people(b) for v, b in bodies.items()}
            common = set.intersection(*own.values())
            who = [frozenset(p - common) for p in own.values() if p - common]
            if len(who) >= 2 and len(set(who)) >= 2:
                out.append(_mk(aud, f"{path}: anyone can read other people's personal data by counting through '{k}'", "high", aud.base + path, f"access:personal-walk:{path}:{k}",
                               f"Without a login, {len(who)} values of '{k}' each showed the e-mail address or telephone number of a different person. The data is not stored.", conf="medium", ver=LIKELY, cwe=["CWE-639", "CWE-359"], cat="access-control",
                               impact="Names, addresses and orders of all customers can be collected in minutes.", fix="Ask for a login, or for a second detail that only the customer knows (order number plus e-mail address), and slow down repeated requests."))
                continue
        if len(bodies) >= 2 and len({b for b in bodies.values()}) >= 2:
            out.append(_mk(aud, f"{path}: different records are returned for different '{k}' values ({label} session) - check who may read them", "medium", aud.base + path, f"access:idor-enum:{path}:{k}",
                           f"{len(bodies)} different values of '{k}' ({', '.join(sorted(bodies)[:4])}) each returned a 200 page with different content. AEGIS cannot tell whose records they are.", conf="low", ver=V.NEEDS_MANUAL.value, cwe=["CWE-639"], cat="access-control",
                           impact="If these records belong to different customers, anyone can read them by changing the number or reference (insecure direct object reference).",
                           fix="Check on the server that the record belongs to the signed-in user (or the user's organisation) for every read, edit and delete; use unguessable IDs as a second layer, not the only one."))
    return out


ACTION_NAMES = re.compile(r"(?i)^(action|op|do|cmd|mode|method|fn|func|act|what|page)$")
READ_VERBS = ["secrets", "config", "configuration", "debug", "info", "env", "settings", "keys", "users", "status", "version", "dump", "admin", "list"]


NOT_READ = re.compile(r"(?i)(^|[_-])(add|create|delete|remove|update|edit|save|set|reset|drop|send|import|upload|pay|buy|order|clear|run|exec|install|register|login|logout)([_-]|$)|^(add|create|delete|remove|update|save)[A-Z]")


def is_json(r) -> bool:
    return r is not None and ("json" in r.headers.get("content-type", "") or r.text.lstrip()[:1] in "{[" and bool(r.text.strip()))


def offered_words(text: str) -> list[str]:
    """Words that an error message lists as allowed: {"available_actions": ["products", "config"]} or 'action must be one of: list, show'."""
    m = re.search(r"""(?i)["'](?:available|allowed|valid|supported|possible|known|accepted)_?\w*["']\s*:\s*\[([^\]]{3,600})\]""", text[:20_000])
    if m:
        return re.findall(r"""["']([A-Za-z][\w.-]{1,40})["']""", m.group(1))[:20]
    m = re.search(r"(?i)(?:must be one of|allowed values(?: are)?|valid (?:values|actions|options)(?: are)?|choose from|expected one of)\W{0,4}([\w ,'\"|/-]{5,300})", text[:20_000])
    return [w for w in re.findall(r"[A-Za-z][\w-]{1,40}", m.group(1)) if w.lower() not in ("and", "or", "the")][:20] if m else []


async def action_verbs(aud, client, res) -> list[Finding]:
    """API-like pages with an 'action' style parameter: try harmless READ verbs only (no create/delete/update words) and look for secrets in the answer."""
    out = []
    todo = [(b.split("?")[0], next(n for n in names if ACTION_NAMES.match(n))) for b, names in list(res.params.items()) if any(ACTION_NAMES.match(n) for n in names)]
    have = {k for k, _ in todo}
    for u in [u for u in [*res.pages, *sorted(res.api_urls)] if "?" not in u and u not in have and not crawler.UNSAFE_URL.search(u)][:60]:
        plain = await aud.get(u, client=client)                      # one address with many functions: a nonsense word in 'action' changes the answer
        if plain is None or plain.status_code >= 500 or not is_json(plain):
            continue
        for nm in ("action", "op", "method", "cmd"):
            odd = await aud.get(f"{u}?{nm}=aegis-nonsense", client=client)
            if odd is not None and is_json(odd) and len(odd.text) < 3000 and odd.text != plain.text and (offered_words(odd.text) or re.search(r"(?i)(invalid|unknown|unsupported)\W+(action|op|method|command)", odd.text)):
                todo.append((u, nm))
                break
    for k, nm in todo[:12]:
        odd = await aud.get(f"{k}?{nm}=aegis-nonsense", client=client)
        offered = offered_words(odd.text) if odd is not None else []   # the error message itself names the functions that exist
        for verb in [v for v in dict.fromkeys(offered + READ_VERBS) if not crawler.UNSAFE_URL.search("/" + v) and not NOT_READ.search(v)][:24]:
            r = await aud.get(f"{k}?{nm}={verb}", client=client)
            if r is None or r.status_code != 200:
                continue
            body = r.text[:100_000]
            if "json" in r.headers.get("content-type", "") or body.lstrip().startswith(("{", "[")):
                if odd is not None and (body == odd.text or offered_words(body)):
                    continue                                          # the error text again: it may well contain the word 'secrets'
                from .deep import Deep
                gives = Deep.gives_away(r)
                keyed = re.search(r"(?i)\"(db_?(pass\w*|user|host)|\w*secret\w*|\w*api_?key|private_?key|jwt\w*)\"\s*:\s*\"[^\"]{4,}", body)
                if (gives and "error page" not in gives) or keyed:
                    out.append(_mk(aud, f"{urlparse(k).path}?{nm}={verb} returns secrets or configuration without signing in", "high", f"{k}?{nm}={verb}", f"api:sensitive:{urlparse(k).path}:{nm}={verb}",
                                   f"GET {urlparse(k).path}?{nm}={verb} -> 200 JSON containing secret-looking fields (values not stored).", conf="medium", ver=LIKELY, cwe=["CWE-200", "CWE-306"], cat="api-exposure",
                                   impact="Keys, passwords or internal settings are readable by anyone.", fix="Remove the debug/config actions from production or require an administrator session; never return secret values."))
    return out


async def known_cves(aud, client, res) -> list[Finding]:
    """A few high-impact, well-known flaws with a safe, read-only check each (no code is run; only the existence of a world-readable file or page is proved)."""
    out = []
    import httpx
    from . import probes as _pr
    host = aud.base
    # Apache 2.4.49 / 2.4.50 path traversal (CVE-2021-41773 / CVE-2021-42013): ask for /etc/passwd through an encoded dot-segment under an alias directory
    for alias in ("/icons/", "/cgi-bin/", "/assets/"):
        for enc, cve in ((".%2e", "CVE-2021-41773"), (".%%32%65", "CVE-2021-42013")):
            url = f"{host}{alias}{(enc + '/') * 5}etc/passwd"
            try:
                aud.g.check_url(host + alias)
                await aud.g.throttle()
                req = client.build_request("GET", httpx.URL(url))
                r = await client.send(req, follow_redirects=False)
            except Exception:
                continue
            if r.status_code == 200 and _pr.PASSWD.search(r.text[:100_000]):
                out.append(_mk(aud, f"Web server is vulnerable to path traversal ({cve})", "critical", host + alias, f"cve:{cve}",
                               f"A request using an encoded dot-segment under {alias} returned the content of a world-readable system file (only the fact is stored).", cwe=["CWE-22"], cat="vulnerable-component",
                               impact="Anyone can read files on the server and, if CGI is enabled, usually run commands (Apache 2.4.49/2.4.50).", fix="Upgrade Apache httpd to 2.4.51 or newer and make sure 'Require all denied' covers the root directory."))
    for pth, name, cve, sev in (("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "PHPUnit test runner reachable from the internet", "CVE-2017-9841", "critical"),):
        r = await aud.get(host + pth, client=client)
        other = await aud.get(host + pth.replace("eval-stdin", "aeg-" + secrets.token_hex(3)), client=client)
        if other is not None and r is not None and other.status_code == r.status_code:
            continue                                                  # a made-up file next to it answers the same: this proves nothing
        if r is not None and r.status_code == 200 and aud.auth_cfg and aud.auth_cfg.write_approved:
            x, y = secrets.randbelow(800) + 100, secrets.randbelow(800) + 100
            done = await aud.get(host + pth, method="POST", client=client, content=f"<?php echo {x}*{y};")
            if done is not None and done.text.strip() == str(x * y):
                out.append(_mk(aud, f"PHPUnit's test runner runs any program text that a visitor sends ({cve})", sev, host + pth, f"kev-test:{cve}",
                               f"AEGIS sent one line that multiplies {x} by {y}; the answer was the result. Nothing else was run.", cwe=["CWE-94"], cat="cve-detection",
                               impact="Full takeover of the server. This flaw is on CISA's list of flaws that attackers really use.", fix="Delete the vendor/phpunit folder from the live site, block /vendor in the web server, then look for signs that somebody was there before you."))
                continue
        if r is not None and r.status_code in (200, 500) and ("html" not in r.headers.get("content-type", "") or not r.text.strip()) and len(r.text) < 2000:
            out.append(_mk(aud, name + f" ({cve})", sev, host + pth, f"cve:{cve}", f"GET {pth} -> HTTP {r.status_code} (the file exists and is executable by the web server; nothing was sent to it).",
                           conf="medium", ver=LIKELY, cwe=["CWE-94"], cat="vulnerable-component", impact="Old PHPUnit versions run any PHP code sent to this file: full takeover.", fix="Delete the vendor/phpunit folder from production (install dev dependencies only on developer machines) or block /vendor in the web server."))
    return out


# ---- generic content discovery (unlinked files and handlers) ----
BACKUP_NAMES = ["backup.bak", "backup.zip", "backup.sql", "db.sql", "dump.sql", "database.sql", "config.php.bak", "config.bak", ".env", ".env.bak", ".git/HEAD", "web.config.bak", "settings.py.bak", "application.properties", "config.json"]
BACKUP_SUFFIXES = [".bak", ".backup", ".old", ".orig", "~", ".save", ".swp"]
HANDLER_HINTS = {  # unlinked handler names -> the parameter names such handlers usually take (tested only if the page answers)
    "redirect": ["url", "to", "next", "return"], "redirect.php": ["url", "to", "next"], "go": ["url", "to"], "out": ["url"], "goto": ["url"], "link": ["url"],
    "xml": ["xml", "data"], "xml.php": ["xml", "data"], "download": ["file", "path", "name"], "view": ["file", "page"], "fetch": ["url"], "proxy": ["url"], "preview": ["url", "template"],
    "debug": ["id"], "debug_info": ["id"], "export": ["id", "file", "format"], "import": ["url", "file"], "api/debug_info.php": ["id"], "api/export_file.php": ["file", "path", "name"],
    "api/download_attachment.php": ["file", "path", "id"], "api/import_feed.php": ["url", "feed"], "api/export_project.php": ["id", "format"],
}
SIG_BACKUP = re.compile(r"(?i)<\?php|password|passwd|secret|api[_-]?key|db_|DROP TABLE|CREATE TABLE|INSERT INTO|^ref: refs/|\[core\]|PK\x03\x04")


async def discover_paths(aud, client, res, label="anonymous") -> list[Finding]:
    """Look for unlinked leftovers next to what the crawl already saw: backup copies of known pages (page.php.bak / .backup / ~), common backup/config names in the site root and
    in each seeded directory, and well-known handler names (redirect, download, debug, import...). A hit needs a 200 that differs from the site's soft-404 answer and, for
    backups, content that looks like code/credentials/SQL. Handlers that answer get their usual parameter names registered so the normal probes test them."""
    out: list[Finding] = []
    base = aud.base
    pages = sorted({u.split("?")[0] for u in res.pages})
    dirs = {"/"}
    for u in list(res.pages) + [k for k in res.params] + sorted(res.api_urls):
        p = urlparse(u).path
        parts = [x for x in p.split("/") if x][:-1]
        for i in range(1, min(len(parts), 3) + 1):
            dirs.add("/" + "/".join(parts[:i]) + "/")
    cands: list[str] = []
    for d in sorted(dirs)[:8]:
        cands += [d + n for n in BACKUP_NAMES] + ([d + "actuator/env", d + "actuator/heapdump"] if d != "/" else [])
    for k in pages[:40]:
        p = urlparse(k).path
        if re.search(r"\.(php|asp|aspx|jsp|py|rb|cfg|conf|ini|json)$", p, re.I):
            cands += [p + s for s in BACKUP_SUFFIXES]
    handler_paths = []
    for d in sorted(dirs)[:3]:
        for h in HANDLER_HINTS:
            if "/" in h and d != "/":
                continue
            for ext in ([""] if "." in h else ["", ".php"]):
                handler_paths.append(d + h + ext)
    try:
        rnd = await aud.get(base + "/aeg-" + secrets.token_hex(4) + "-nope", client=client)
        soft = (rnd.status_code, len(rnd.content)) if rnd is not None else (404, 0)
    except ScopeError:
        raise
    except Exception:
        rnd, soft = None, (404, 0)

    def is_soft(r) -> bool:
        return r is None or r.status_code != 200 or (soft[0] == 200 and abs(len(r.content) - soft[1]) < 30 and (rnd is None or r.headers.get("content-type") == rnd.headers.get("content-type")))

    sem = asyncio.Semaphore(6)

    async def chk_backup(path):
        async with sem:
            try:
                r = await aud.get(base + path, client=client)
            except ScopeError:
                return
            except Exception:
                return
        if is_soft(r) or not r.content:
            return
        ct = r.headers.get("content-type", "")
        head = r.content[:4000].decode("latin-1", "replace")
        if "text/html" in ct and path.endswith((".bak", "~", ".sql", ".env", ".old", ".orig", ".backup")) and "<html" in head.lower()[:300]:
            return
        if not SIG_BACKUP.search(head) and not path.endswith(".zip"):
            return
        if path.endswith(".zip") and not head.startswith("PK"):
            return
        out.append(Finding(title=f"Leftover or backup file reachable: {path}", category="exposed-files", severity="high", asset=aud.host, source="aegis-discover", url=base + path,
                           rule_id=f"exposed:{path}", confidence="high", verification=V.CONFIRMED, cwe=["CWE-530"],
                           evidence=f"GET {path} -> 200, {len(r.content)} bytes, content looks like code, credentials or SQL (values not shown). The site's own not-found answer differs.",
                           impact="Source code, credentials or database content can be downloaded by anyone.",
                           remediation="Delete backup/old copies from the web root, deny these extensions at the web server, and rotate any secret they contained."))

    neighbours = {}                                             # how each folder answers a name nobody would use: /users/<anything> often answers for every name
    for d in {p.rsplit("/", 1)[0] + "/" for p in handler_paths} - {"/"}:
        try:
            r0 = await aud.get(base + d + "aeg-" + secrets.token_hex(4), client=client)
            neighbours[d] = (r0.status_code, len(r0.content)) if r0 is not None else None
        except Exception:  # noqa: BLE001 - without a neighbour the root answer is used
            neighbours[d] = None

    async def chk_handler(path):
        async with sem:
            try:
                r = await aud.get(base + path, client=client)
            except ScopeError:
                return
            except Exception:
                return
        if r is None or r.status_code in (401, 403, 404, 405, 501) or (r.status_code == soft[0] and r.status_code != 200 and abs(len(r.content) - soft[1]) < 200) or (r.status_code == 200 and soft[0] == 200 and abs(len(r.content) - soft[1]) < 30):
            return
        nb = neighbours.get(path.rsplit("/", 1)[0] + "/")
        if r.status_code >= 500 or (nb and nb[0] == r.status_code and abs(len(r.content) - nb[1]) < 40):
            return
        key = path.lstrip("/")
        names = HANDLER_HINTS.get(key) or HANDLER_HINTS.get(key.rsplit(".", 1)[0]) or HANDLER_HINTS.get(key.split("/")[-1], [])
        if names:
            res.pages.setdefault(base + path, {"status": r.status_code, "depth": 1, "ctype": r.headers.get("content-type", ""), "title": "", "size": len(r.content), "hash": ""})
            for nm in names:
                res.params[base + path].add(nm)

    await asyncio.gather(*(chk_backup(p) for p in dict.fromkeys(cands)), *(chk_handler(p) for p in dict.fromkeys(handler_paths)))
    return out
