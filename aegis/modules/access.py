"""Access-control and token checks for signed-in sessions (read-only: GET requests only, scope-checked and throttled).

What this module CAN find
  * BOLA / IDOR candidates: while signed in as ONE account, does changing the id in a URL (/api/students/12 -> 13) return another record?
  * Function/object-level access between TWO accounts on API endpoints (not only pages).
  * Signed-in API endpoints that return the same data with no login at all.
  * Weak JSON Web Tokens: no expiry, very long life, secrets in claims, 'alg: none', and (advanced profile) a server that accepts an UNSIGNED token.
What it CANNOT do (reported as not assessed): state-changing authorisation (POST/PUT/PATCH/DELETE), mass assignment, business logic.
Findings never contain response bodies or token values - only sizes, status codes and claim NAMES.
"""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from ..models import Finding, Verification as V
from . import auth, crawler

ID_PARAM = re.compile(r"(?i)^(id|uid|user_?id|userid|account(_?id)?|student(_?id)?|order(_?id)?|invoice(_?id)?|doc(ument)?(_?id)?|file(_?id)?|profile(_?id)?|ticket(_?id)?|record(_?id)?|item(_?id)?|class(_?id)?|member(_?id)?|no)$")
SENSITIVE = re.compile(r"(?i)(student|user|account|profile|order|invoice|payment|ticket|message|inbox|grade|result|mark|attendance|medical|health|parent|guardian|salary|payslip|document|file|download|report|record|member|staff|teacher|customer|prefect|library)")
ADMINISH = re.compile(r"(?i)/(admin|manage|manager|staff|moderator|settings|users?|roles?|billing|system)(/|$)")
FAR_ID = "987654321"


def _slots(url: str) -> list[tuple]:
    p = urlparse(url)
    out = [("path", i, seg) for i, seg in enumerate(p.path.split("/")) if re.fullmatch(r"\d{1,12}", seg)]
    out += [("query", k, v) for k, v in parse_qsl(p.query) if ID_PARAM.match(k) and re.fullmatch(r"\d{1,12}", v)]
    return out


def _with_id(url: str, slot: tuple, new: str) -> str:
    p = urlparse(url)
    if slot[0] == "path":
        segs = p.path.split("/")
        segs[slot[1]] = new
        return urlunparse(p._replace(path="/".join(segs)))
    q = [(k, new if k == slot[1] else v) for k, v in parse_qsl(p.query)]
    return urlunparse(p._replace(query=urlencode(q)))


def _pattern(url: str) -> str:
    u = url
    for sl in _slots(url):
        u = _with_id(u, sl, "{id}")
    return u


def _body_ok(r) -> bool:
    if r is None or r.status_code != 200 or r.is_redirect:
        return False
    if "json" in r.headers.get("content-type", "").lower():          # small JSON answers are normal ({"me":"alice"}); empty ones are not
        return len(r.content) > 2 and r.text.strip() not in ("{}", "[]", "null")
    return len(r.content) > 20 and not auth._is_login_like(r.text[:300_000])


def _kind(r) -> str:
    c = r.headers.get("content-type", "").lower()
    return "json" if "json" in c else "html" if "html" in c else c.split(";")[0] or "unknown"


def _candidate_urls(res) -> list[str]:
    seen, out = set(), []
    for u in list(res.api_urls) + [u for u, i in res.pages.items() if i.get("status") == 200]:
        if u not in seen and not crawler.STATIC_EXT.search(u):
            seen.add(u)
            out.append(u)
    return out


def form_links(res) -> dict[str, tuple]:
    """Addresses behind GET forms that carry a fixed record number (an export button, say): full address -> (path, the number)."""
    out = {}
    for f in res.forms:
        if f["method"] != "get" or crawler.UNSAFE_URL.search(f["action_url"]):
            continue
        ids = [(x["name"], x["value"]) for x in f["inputs"] if x.get("type") == "hidden" and re.search(r"(?i)(^|_)id$", x["name"] or "") and re.fullmatch(r"\d{1,12}", x.get("value") or "")]
        if ids:
            rest = {x["name"]: x.get("value") or (x.get("options") or [""])[0] for x in f["inputs"] if x["name"] and x.get("type") not in ("submit", "button")}
            base = f["action_url"].split("?")[0]
            out[base + "?" + urlencode({k: v for k, v in {**rest, **dict(ids)}.items() if v})] = (urlparse(base).path, ids[0][1])
    return out


async def form_cross_account(aud, sessions: dict, results: dict) -> list[Finding]:
    """A's page has a button that fetches A's record; B was never offered that number. Does B get the same file?"""
    from .stateful import _name_of, privileged
    out, done = [], set()
    links = {lb: form_links(results[lb]) for lb in sessions}
    for a in sessions:
        for b in sessions:
            if a == b or privileged(aud, b, _name_of(sessions, b)):
                continue
            offered = {v for v in links[b].values()}
            for u, (path, num) in list(links[a].items())[:12]:
                if (path, num) in offered or (path, b) in done or len(done) > 20:
                    continue
                mine, other = await aud.get(u, client=sessions[a].client), await aud.get(u, client=sessions[b].client)
                if not _body_ok(mine) or not _body_ok(other) or len(mine.content) < 40 or _kind(mine) != _kind(other) or not auth._similar(mine.text, other.text):
                    continue
                far = await aud.get(re.sub(r"=%s(?=&|$)" % num, "=" + FAR_ID, u), client=sessions[b].client)
                if _body_ok(far) and auth._similar(far.text, other.text):
                    continue                                          # the number changes nothing: not a record
                done.add((path, b))
                out.append(Finding(title=f"Account '{b}' can fetch a record of '{a}' through {path}", category="access-control", severity="high", asset=aud.host, source="aegis-access", url=u,
                                   rule_id=f"access:form-cross:{a}>{b}:{path}", confidence="medium", verification=V.LIKELY.value, cwe=["CWE-639", "CWE-862"],
                                   evidence=f"A button on a page of '{a}' fetches record {num}. '{b}' was never offered that number, but the same address gave '{b}' the same {_kind(other)} answer ({len(other.content)} bytes); a number that cannot exist did not. The content is not stored.",
                                   impact="Any signed-in user can fetch other people's records by counting through the numbers.",
                                   remediation="Look the record up together with the signed-in user (WHERE id = ? AND the user is a member), and answer 404 otherwise.",
                                   description="If both accounts belong to the same group, sharing can be intended: check that first."))
    return out


async def bola_neighbours(aud, label: str, s, res, cap: int = 25) -> list[Finding]:
    """Signed in as ONE account: does the id in the URL decide which record I get? Fetch the neighbouring id with the same session."""
    man = (aud.auth_cfg.manifest or {}) if aud.auth_cfg else {}
    if label in man.get("privileged", []):
        return []                                    # an administrator is meant to see other records
    covered = set()
    for r in man.get("resources", []):
        for k in ("read", "write", "delete"):
            q = r.get(k)
            q = q if isinstance(q, str) else (q or {}).get("url", "")
            if q:
                covered.add(_pattern(q if q.startswith("http") else aud.base + "/" + q.lstrip("/")))
    pats: dict = {}
    for u in _candidate_urls(res):
        sl = _slots(u)
        if sl and _pattern(u) not in covered:        # ground truth from the manifest replaces the guess for these URLs
            pats.setdefault(_pattern(u), (u, sl[0]))
    out, tested = [], 0
    for pat, (u, slot) in list(pats.items())[:cap]:
        r0 = await aud.get(u, client=s.client)
        if not _body_ok(r0):
            continue
        tested += 1
        val = int(slot[2])
        r1 = None
        for nb in ([val + 1] + ([val - 1] if val > 1 else [])):
            r1 = await aud.get(_with_id(u, slot, str(nb)), client=s.client)
            if _body_ok(r1):
                nb_url = _with_id(u, slot, str(nb))
                break
        else:
            continue
        if auth._similar(r0.text, r1.text):
            continue                                         # the id is ignored: same page whatever the id
        rfar = await aud.get(_with_id(u, slot, FAR_ID), client=s.client)
        if _body_ok(rfar) and auth._similar(r1.text, rfar.text):
            continue                                         # catch-all answer (single-page app / default page), not a record
        path = urlparse(u).path
        sens = bool(SENSITIVE.search(path + "?" + urlparse(u).query))
        out.append(Finding(
            title=f"Possible BOLA/IDOR: changing the id in {path} returns another record (signed in as '{label}')",
            category="access-control", severity="high" if sens else "medium", asset=aud.host, source="aegis-access", url=nb_url,
            rule_id=f"access:bola-neighbour:{label}:{pat}", confidence="low", verification=V.NEEDS_MANUAL.value, cwe=["CWE-639", "CWE-862"],
            evidence=f"As '{label}', {u} answered HTTP 200 ({_kind(r0)}, {len(r0.content)} bytes). The neighbouring id answered HTTP 200 too "
                     f"({_kind(r1)}, {len(r1.content)} bytes, different content) while an id that cannot exist did not look the same. "
                     "AEGIS does not read or store the records.",
            impact="If this account is not meant to see other people's records, anyone logged in can read every record by counting ids (students, parents, orders, documents...).",
            remediation="On the server, for every request check that the signed-in user is allowed to see THAT record (owner id, class/teacher assignment, role). Do not rely on the id being hard to guess; prefer non-sequential ids as a second layer.",
            description="Needs a human check: teachers or admins may legitimately see other records. Open both URLs as an ordinary low-privilege account and as the owner of the record. With two accounts of different roles AEGIS also compares them (see cross-account findings)."))
    aud.details["access"] = aud.details.get("access", "") + f"[{label}] {tested} id-bearing URLs tested for neighbouring-id access ({len(pats)} found); "
    return out


async def api_cross_account(aud, sessions: dict, results: dict, cap: int = 40) -> list[Finding]:
    """For each ordered pair (A, B): API endpoints that A's pages called and B's never did: can B fetch them?"""
    out, labels = [], list(sessions)
    for a in labels:
        for b in labels:
            if a == b:
                continue
            seen_paths, cands = set(), []
            for u in sorted(results[a].api_urls):                      # one candidate per path: volatile query strings (socket.io handshakes, timestamps) are noise
                pu = urlparse(u).path
                if u in results[b].api_urls or pu in seen_paths or "/socket.io" in pu or pu.endswith((".map", ".js", ".css")):
                    continue
                seen_paths.add(pu)
                cands.append(u)
            cands = cands[:cap]
            hits = 0
            for u in cands:
                r = await aud.get(u, client=sessions[b].client)
                if not _body_ok(r):
                    continue
                path = urlparse(u).path
                adm = bool(ADMINISH.search(path))
                idor = bool(_slots(u))
                hits += 1
                out.append(Finding(
                    title=f"Account '{b}' can call an API endpoint only '{a}'s pages used ({'admin-style function' if adm else 'object-level' if idor else 'endpoint'}): {path}",
                    category="access-control", severity="high" if (adm or idor or SENSITIVE.search(path)) else "medium", asset=aud.host, source="aegis-access", url=u,
                    rule_id=f"access:api-cross:{a}>{b}:{path}:{urlparse(u).query}", confidence="medium", verification=V.LIKELY.value if _kind(r) == "json" else V.NEEDS_MANUAL.value,
                    cwe=["CWE-285" if adm else "CWE-639", "CWE-862"],
                    evidence=f"'{a}''s own pages called this endpoint; '{b}' never did, but calling it with '{b}''s session returned HTTP 200 ({_kind(r)}, {len(r.content)} bytes, not a login/denied page).",
                    impact="One role can use data or functions meant for another role by calling the API directly; the user interface hiding the button does not protect it.",
                    remediation="Enforce the role/ownership check in the API itself for every endpoint and method, not only in the interface.",
                    description="Needs a human check: the endpoint may be intentionally shared between roles."))
                if hits >= 15:
                    break
    return out


async def anonymous_api(aud, label: str, s, res, cap: int = 30) -> list[Finding]:
    """API endpoints the signed-in session used: do they return the same data with NO session at all?"""
    out = []
    public = list((aud.auth_cfg.manifest or {}).get("public_paths", [])) if aud.auth_cfg else []        # endpoints the client says are public on purpose
    for u in [x for x in sorted(res.api_urls) if urlparse(x).path not in public][:cap]:
        ra = await aud.get(u, client=s.client)
        if not _body_ok(ra) or _kind(ra) != "json":
            continue
        async with auth._new_client(verify=not aud.auth_cfg.allow_invalid_tls) as anon:
            rn = await aud.get(u, client=anon)
        if not _body_ok(rn):
            continue
        la, ln = len(ra.content), len(rn.content)
        same = min(la, ln) / max(la, ln) > 0.95
        path = urlparse(u).path
        out.append(Finding(
            title=f"API endpoint answers WITHOUT logging in: {path}", category="access-control",
            severity="high" if (same and (SENSITIVE.search(path) or ADMINISH.search(path))) else "medium", asset=aud.host, source="aegis-access", url=u,
            rule_id=f"access:api-anon:{path}:{urlparse(u).query}", confidence="high" if same else "medium",
            verification=V.CONFIRMED.value if same else V.NEEDS_MANUAL.value, cwe=["CWE-306", "CWE-862"],
            evidence=f"The page of '{label}' calls this endpoint. A request with no cookie and no token also returned HTTP 200 (JSON, {ln} bytes vs {la} bytes when signed in" + (", essentially the same size)." if same else ")."),
            impact="Anyone on the internet can read this data without an account.",
            remediation="Require authentication and an ownership/role check on the API endpoint itself. Then decide whether any part is meant to be public.",
            description="Confirm what the data is: some endpoints (menus, public notices) are meant to be open."))
    return out


# ------------------------------------------------------------------------------------------------ JWT ---
def _b64(x: str) -> bytes:
    return base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))


def decode_jwt(token: str):
    h, p, sig = token.split(".")
    return json.loads(_b64(h)), json.loads(_b64(p)), sig


WEAK_SECRETS = ["secret", "random", "password", "jwt", "jwtsecret", "jwt_secret", "changeme", "123456", "key", "admin", "test", "your-256-bit-secret", "supersecret", "secretkey",
                "mysecret", "s3cr3t", "default", "token", "letmein", "qwerty", "hs256-secret", "my_secret_key", "development", "dev"]


def jwt_findings(aud, label: str, s) -> list[Finding]:
    """Passive analysis of a JSON Web Token the app received. Reports claim NAMES and timings only, never values."""
    supplied = [s.account.bearer] if getattr(s.account, "bearer", "") else []        # tokens the operator supplied are analysed too
    tokens = [t for t in ([s.token] if s.token else []) + supplied + list(s.extra_secrets) if t.count(".") == 2 and t.startswith("eyJ")]
    in_storage = any(t in json.dumps(s.storage) for t in tokens) if s.storage else False
    out = []
    for t in dict.fromkeys(tokens):
        try:
            hdr, pl, sig = decode_jwt(t)
        except Exception:
            continue
        host = aud.host

        def add(title, sev, ev, rule, fix, cwe, ver=V.LIKELY.value):
            out.append(Finding(title=title, category="session", severity=sev, asset=host, source="aegis-access", url=s.landing or aud.base + "/",
                               rule_id=f"jwt:{rule}:{label}", confidence="medium", verification=ver, cwe=cwe, evidence=ev,
                               impact="A weak or forgeable login token lets an attacker keep access, or pretend to be another user.", remediation=fix))
        alg = str(hdr.get("alg", "")).lower()
        if alg in ("none", "") or not sig:
            add(f"Login token for '{label}' is not signed (alg: {hdr.get('alg')!r})", "critical", "The JSON Web Token header says it is unsigned or has an empty signature.", "alg-none",
                "Always sign tokens (HS256 with a long random secret, or RS256/ES256) and reject 'none' on the server.", ["CWE-347"])
        if alg in ("hs256", "hs384", "hs512"):
            import hashlib
            import hmac
            hm = {"hs256": hashlib.sha256, "hs384": hashlib.sha384, "hs512": hashlib.sha512}[alg]
            head, payload, _ = t.split(".")
            for i, sec in enumerate(WEAK_SECRETS):
                mac = hmac.new(sec.encode(), f"{head}.{payload}".encode(), hm).digest()
                if base64.urlsafe_b64encode(mac).rstrip(b"=").decode() == sig if isinstance(sig, str) else False:
                    add(f"Login token for '{label}' is signed with a guessable secret", "critical",
                        f"The token's signature matches entry #{i + 1} of a built-in list of {len(WEAK_SECRETS)} very common signing secrets (the secret itself is not stored). Anyone can forge tokens for any user.", "weak-secret",
                        "Replace the signing secret with a long random value (32+ random bytes) kept only on the server, rotate it, and invalidate existing tokens.", ["CWE-521", "CWE-347"], V.CONFIRMED.value)
                    break
        exp, iat = pl.get("exp"), pl.get("iat")
        if exp is None:
            add(f"Login token for '{label}' never expires", "medium", "The token has no 'exp' (expiry) claim.", "no-exp", "Give access tokens a short life (for example 15-60 minutes) and use refresh tokens.", ["CWE-613"])
        elif isinstance(exp, (int, float)) and isinstance(iat, (int, float)) and exp - iat > 7 * 86400:
            add(f"Login token for '{label}' lives {int((exp - iat) / 86400)} days", "low", f"exp - iat = {int((exp - iat) / 86400)} days: a stolen token works for that long.", "long-life",
                "Shorten the lifetime of access tokens; rotate refresh tokens.", ["CWE-613"])
        bad = [k for k in pl if re.search(r"(?i)pass(word)?$|^pwd$|secret|api_?key|ssn|^ic$|nric", k)]
        if bad:
            add(f"Login token for '{label}' carries sensitive claims: {', '.join(bad)}", "high", "Token payloads are only encoded, not encrypted: anyone holding the token can read these claim names' values.", "sensitive-claims",
                "Keep secrets and personal identifiers out of tokens; store them server-side.", ["CWE-522"], V.CONFIRMED.value)
        roles = [k for k in pl if re.search(r"(?i)^(role|roles|is_?admin|admin|permissions?|scope|group)s?$", k)]
        if roles:
            add(f"Login token for '{label}' carries authorisation claims: {', '.join(roles)}", "info", "The token states the user's role/permissions. Safe only if the server verifies the signature on every request and never trusts unsigned or edited tokens.", "authz-claims",
                "Verify the signature and re-check permissions server-side. On the advanced profile AEGIS tests whether unsigned tokens are accepted.", ["CWE-345"], V.NEEDS_MANUAL.value)
        if in_storage:
            add(f"Login token for '{label}' is kept in browser storage (readable by any injected script)", "low", "The token was found in localStorage/sessionStorage. A single cross-site-scripting bug would let an attacker steal it.", "in-storage",
                "Prefer an HttpOnly, Secure, SameSite cookie for the session, or keep the token in memory with a strict Content-Security-Policy.", ["CWE-922"], V.NEEDS_MANUAL.value)
    return out


# ------------------------------------------------------------------------------------------ OpenAPI ---
SPEC_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs", "/api/openapi.json", "/swagger/v1/swagger.json")


async def openapi_discover(aud, label: str, s, res) -> list[Finding]:
    """If the site publishes an OpenAPI/Swagger description, add its GET endpoints to the list the access checks use, and note write operations that declare no security."""
    out = []
    for sp in SPEC_PATHS:
        r = await aud.get(aud.base + sp, client=s.client)
        if r is None or r.status_code != 200 or "json" not in r.headers.get("content-type", "").lower():
            continue
        try:
            spec = r.json()
            paths = spec["paths"]
        except Exception:
            continue
        gsec = bool(spec.get("security"))
        added, open_writes = 0, []
        for pth, ops in paths.items():
            if not isinstance(ops, dict):
                continue
            if "get" in ops and "{" in pth and len(getattr(res, "path_templates", ())) < 20:
                res.path_templates.add(aud.base + re.sub(r"\{[^}]+\}", "{}", pth, count=1) if pth.count("{") == 1 else "")
            url = aud.base + re.sub(r"\{[^}]+\}", "1", pth)
            if crawler.UNSAFE_URL.search(url):                  # e.g. GET /createdb or /reset: described as a GET but it changes data - never call it
                continue
            if "get" in ops and url not in res.api_urls and len(res.api_urls) < 200:
                res.api_urls.add(url)
                added += 1
            for m in ("post", "put", "patch", "delete"):
                op = ops.get(m)
                if isinstance(op, dict) and not op.get("security") and not gsec:
                    open_writes.append(f"{m.upper()} {pth}")
        out.append(Finding(title=f"API description (OpenAPI) is public at {sp}: {len(paths)} operations listed", category="api", severity="low", asset=aud.host, source="aegis-access",
                           url=aud.base + sp, rule_id=f"api:openapi-public:{sp}", confidence="high", verification=V.CONFIRMED.value, cwe=["CWE-200"],
                           evidence=f"The API description answers without special access; {added} GET endpoints were added to the access checks." + (f" Write operations that declare no security: {', '.join(open_writes[:8])}." if open_writes else ""),
                           impact="It hands attackers a complete map of the API, including admin and write operations.", remediation="Publish the description only to people who need it (staff, partners), not on the public internet in production."))
        break
    return out
