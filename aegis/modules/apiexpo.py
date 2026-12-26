"""API exposure discovery: which APIs/data stores can an anonymous visitor reach?

Read-only (GET/OPTIONS), scope-checked, profile active_safe. Findings say what the endpoint returned without
authentication; whether that is intended is a human decision (needs_manual) unless the content is plainly sensitive.
AEGIS never replays discovered API keys/tokens against third-party services.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlparse

from ..models import Finding, Verification as V
from . import careful

CANDIDATES = [
    "/api", "/api/", "/api/v1/", "/api/v2/", "/api/users", "/api/v1/users", "/api/user", "/api/admin", "/api/config", "/api/settings",
    "/api/orders", "/api/customers", "/api/accounts", "/api/debug", "/v1/users", "/rest/user", "/users.json",
    "/wp-json/wp/v2/users", "/wp-json/", "/wp-json/wp/v2/posts?per_page=1",
    "/.well-known/openid-configuration", "/v2/api-docs", "/v3/api-docs", "/swagger-resources", "/api/swagger.json",
    "/_cat/indices", "/_cluster/health", "/solr/admin/cores?action=STATUS", "/jolokia/version", "/metrics", "/debug/vars", "/console/",
]
SENSITIVE_KEY = re.compile(r"(?i)\"[\w\-]*?(password|passwd|pwd|hash|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|ssn|iban|card[_-]?number|cvv)[\w\-]*\"\s*:\s*\"[^\"]{4,}\"")
FIREBASE = re.compile(r"authDomain|firebaseapp\.com|storageBucket")


def public_by_design(value: str, text: str) -> bool:
    """A Firebase web app hands its API key to every visitor: the key names the project and opens nothing by itself. What it does open is tested by
    the Firebase checks. The same key without the Firebase settings around it is still reported."""
    return value.startswith("AIza") and bool(FIREBASE.search(text))


def without_public_keys(text: str) -> str:
    return re.sub(r"""["']?apiKey["']?\s*:\s*["']AIza[\w-]+["'],?""", "", text) if FIREBASE.search(text) else text


PERSON_KEY = re.compile(r"(?i)^(gender|sex|jantina|dob|birth_?(date|day)|date_?of_?birth|ic|ic_?(no|number)|nric|passport|phone|mobile|telefon|no_?tel|e?_?mail|guardian|parents?|surname|(first|last|full)_?name|student_?(id|no)|diagnosis|blood_?type)$")
NAME_KEY = re.compile(r"(?i)^(name|nama|(full|first|last|user)_?name|surname)$")
PEOPLE = re.compile(r"(?i)(student|pupil|pelajar|murid|staff|teacher|guru|employee|user|member|prefect|librarian|patient|customer|parent|people|person|contact)")


def people(body: str, path: str) -> tuple[int, list[str], bool]:
    """(records, field names, sure) when a JSON answer is a list of people. A list of goods also has names and pictures, so either a field that only people have or the word in the address is needed."""
    try:
        d = json.loads(body)
    except ValueError:
        return 0, [], False
    lists = [d] if isinstance(d, list) else [v for v in d.values() if isinstance(v, list)] if isinstance(d, dict) else []
    for rows in lists:
        rows = [r for r in rows if isinstance(r, dict)]
        keys = sorted({k for r in rows[:50] for k in r if r[k] not in (None, "")})
        if len(rows) >= 3 and any(NAME_KEY.match(k) for k in keys):
            sure = any(PERSON_KEY.match(k) for k in keys)
            if sure or PEOPLE.search(path):
                return len(rows), keys, sure
    return 0, [], False


EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
STACKTRACE = re.compile(r"Traceback \(most recent call last\)|at [\w.$]+\([\w]+\.java:\d+\)|SQLSTATE\[|Fatal error:|Stack trace:|System\.[\w.]+Exception|ORA-\d{5}|You have an error in your SQL syntax", re.I)
INFO_ONLY = ("/.well-known/openid-configuration", "/wp-json/", "/api/health")


def _shape(body: str) -> str:
    """Describe the structure without leaking values."""
    try:
        j = json.loads(body)
    except Exception:
        return f"non-JSON, {len(body)} bytes"
    if isinstance(j, list):
        keys = sorted(j[0].keys())[:8] if j and isinstance(j[0], dict) else []
        return f"JSON array of {len(j)} items; keys: {', '.join(keys) or 'n/a'}"
    if isinstance(j, dict):
        return f"JSON object; keys: {', '.join(sorted(j.keys())[:10])}"
    return "JSON scalar"


async def check(a) -> None:
    """a = WebAuditor"""
    b_status, b_len = await a._baseline404()
    paths = list(CANDIDATES)
    for asset in a.assets:
        if asset.get("type") == "endpoint" and urlparse(asset["value"]).hostname == a.host:
            p = urlparse(asset["value"]).path
            if careful.changes_data(p) and not a.gate.writes_allowed:
                a.gate.refused.add(p)                                    # listed in the report as "not called"
            elif p and p not in paths and not re.search(r"(?i)\.(js|css|map|png|jpe?g|svg|gif|woff2?|ico|html?)$|/_next/|/static/", p):
                paths.append(p)
    paths = paths[:150]
    reached = []

    async def probe(path):
        url = urljoin(a.base + "/", path.lstrip("/")) if not path.startswith("/") else a.base + path
        r = await a.get(url)
        if r is None:
            return
        body = r.text[:3_000_000]
        ct = r.headers.get("content-type", "")
        if r.status_code in (401, 403):
            a.assets.append({"type": "api_endpoint", "value": url, "protected": True, "status": r.status_code})
            return
        if r.status_code != 200 or not body.strip():
            return
        if b_status == 200 and abs(len(r.content) - b_len) < 30:
            return
        is_json = "json" in ct or body.lstrip().startswith(("{", "["))
        base_path = path.split("?")[0]
        ev_base = f"GET {path} -> 200 without credentials; {_shape(body) if is_json else f'{ct or chr(63)}, {len(body)} bytes'}"
        # specific high-value cases first
        if base_path == "/_cat/indices" and re.search(r"\b(green|yellow|red)\s+open\b", body):
            a.add(title="Elasticsearch is open to the internet without authentication", category="api-exposure", severity="critical", url=url, evidence=ev_base,
                  confidence="high", verification=V.CONFIRMED.value, cwe=["CWE-306"], rule_id="api:es-open",
                  impact="Anyone can read, modify or delete all indexed data.", remediation="Bind to localhost/private network, enable security (auth + TLS), firewall port 9200.")
            return
        if base_path == "/_cluster/health" and "cluster_name" in body:
            a.add(title="Elasticsearch cluster API is open", category="api-exposure", severity="critical", url=url, evidence=ev_base, confidence="high", verification=V.CONFIRMED.value,
                  cwe=["CWE-306"], rule_id="api:es-open")
            return
        if base_path == "/metrics" and "# HELP" in body:
            a.add(title="Prometheus metrics endpoint is public", category="api-exposure", severity="medium", url=url, evidence=ev_base, confidence="high", verification=V.CONFIRMED.value,
                  cwe=["CWE-200"], rule_id="api:metrics", impact="Leaks internal service names, versions, routes and traffic levels.",
                  remediation="Restrict /metrics to the monitoring network or add authentication.")
            return
        if base_path == "/wp-json/wp/v2/users" and is_json and '"slug"' in body:
            a.add(title="WordPress REST API discloses user accounts", category="api-exposure", severity="medium", url=url, evidence=ev_base, confidence="high",
                  verification=V.CONFIRMED.value, cwe=["CWE-200"], rule_id="api:wp-users",
                  impact="Usernames make password guessing and phishing far easier.", remediation="Restrict the users endpoint to authenticated users (plugin or filter rest_endpoints).")
            return
        if base_path in ("/jolokia/version", "/debug/vars", "/console/", "/solr/admin/cores") and (is_json or "Console" in body or "memstats" in body):
            a.add(title=f"Management/debug interface exposed: {base_path}", category="api-exposure", severity="high", url=url, evidence=ev_base, confidence="medium",
                  verification=V.LIKELY.value, cwe=["CWE-306"], rule_id=f"api:mgmt:{base_path}", remediation="Remove from production or restrict to administrators/internal network.")
            return
        if base_path in INFO_ONLY:
            return
        if not is_json:
            return
        sens = SENSITIVE_KEY.search(without_public_keys(body))
        n, keys, sure = people(body, base_path)
        if n and not sens:
            shown = ", ".join(keys[:10])
            a.add(title=f"Records of {n} people are open to everybody: {base_path}", category="api-exposure", severity="high" if sure else "medium", url=url,
                  evidence=f"GET {path} -> 200 without credentials; a list of {n} records with the fields {shown} (values not stored)", confidence="high" if sure else "medium", verification=V.LIKELY.value, cwe=["CWE-306", "CWE-359"],
                  rule_id=f"api:personal:{base_path}", impact="Anyone on the internet can copy the whole list. With children or patients this is especially serious, and data protection law may apply.",
                  remediation="Check the login on the server before this address reads any data, and return only the fields the caller may see. If the list is meant to be public, remove what visitors do not need.")
            reached.append(url)
            return
        emails = len(set(EMAIL.findall(body)))
        if sens or emails >= 3:
            what = f"sensitive field '{sens.group(1)}'" if sens else f"{emails} distinct e-mail addresses"
            a.add(title=f"API endpoint returns sensitive data without authentication ({what})", category="api-exposure", severity="high", url=url,
                  evidence=ev_base + f"; contains {what} (values not stored)", confidence="medium", verification=V.LIKELY.value, cwe=["CWE-306", "CWE-200"],
                  rule_id=f"api:sensitive:{base_path}", impact="Anyone on the internet can read this data; personal-data laws (e.g. PDPA/GDPR) may be triggered.",
                  remediation="Require authentication and object-level authorisation on this endpoint; return only fields the caller may see.")
        elif base_path not in ("/api", "/api/"):
            a.add(title=f"API endpoint reachable without authentication: {base_path}", category="api-exposure", severity="low", url=url, evidence=ev_base,
                  confidence="low", verification=V.NEEDS_MANUAL.value, cwe=["CWE-306"], rule_id=f"api:unauth:{base_path}",
                  impact="May be intentionally public; if not, data or functions are exposed.",
                  remediation="Confirm this endpoint is meant to be public; otherwise require authentication and authorisation.")
        reached.append(url)

    import asyncio
    sem = asyncio.Semaphore(4)

    async def guarded(p):
        async with sem:
            await probe(p)
    await asyncio.gather(*(guarded(p) for p in paths))

    # verbose errors: a bad request to an API-like path should not reveal stack traces/SQL errors
    for p in ("/api/aegis-%s" % a._rand(), "/?id=%27", "/api/v1/%27%22"):
        r = await a.get(a.base + p)
        if r is not None and r.status_code >= 400 and STACKTRACE.search(r.text[:20000]):
            m = STACKTRACE.search(r.text[:20000])
            a.add(title="Verbose error message reveals internal details", category="api-exposure", severity="medium", url=a.base + p,
                  evidence=f"GET {p} -> {r.status_code}; matched: {m.group(0)[:60]}", confidence="high", verification=V.CONFIRMED.value, cwe=["CWE-209"],
                  rule_id="api:verbose-error", impact="Stack traces/SQL errors help attackers craft injection and exploit attacks.",
                  remediation="Disable debug mode, return generic error pages, log details server-side only.")
            break
    # JWTs in cookies / responses (alg none / no expiry)
    for sc in a.home.headers.get_list("set-cookie") if a.home is not None else []:
        _jwt_note(a, sc)


def _jwt_note(a, text: str):
    import base64
    m = re.search(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.([A-Za-z0-9_-]*)", text)
    if not m:
        return
    def dec(seg):
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    try:
        parts = m.group(0).split(".")
        hdr, pl = dec(parts[0]), dec(parts[1])
    except Exception:
        return
    problems = []
    if str(hdr.get("alg", "")).lower() == "none":
        problems.append("alg=none (signature not required)")
    if "exp" not in pl:
        problems.append("no expiry (exp) claim")
    if problems:
        a.add(title="Weak JWT issued to browsers", category="api-exposure", severity="high" if "alg=none" in problems[0] else "medium", url=a.base + "/",
              evidence=f"JWT header alg={hdr.get('alg')}; issues: {', '.join(problems)}", confidence="high", verification=V.CONFIRMED.value, cwe=["CWE-347"],
              rule_id="api:jwt-weak", remediation="Sign tokens with a strong algorithm (RS256/ES256 or long random HS256 key), always set exp, and reject alg=none.")
