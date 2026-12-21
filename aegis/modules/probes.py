"""Input-handling probes on parameters the crawler found (profile: advanced, needs operator approval).

GET requests only, one harmless value per parameter, no data is written. Findings are 'likely' - they show
the application mishandles input and need a human to confirm exploitability:

* reflected input returned un-encoded  -> possible reflected XSS
* a stray quote makes the page print a database error -> possible SQL injection (error-based)
* a redirect parameter accepts an external address     -> open redirect (confirmed: the Location header is observed)
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode

from ..models import Finding, Verification as V
from ..scope import ScopeError

CONF, LIKELY = V.CONFIRMED.value, V.LIKELY.value
REDIRECT_PARAM = re.compile(r"(?i)^(url|next|redirect|redirect_uri|redirect_url|return|returnurl|return_to|goto|dest|destination|continue|target|to|redir|callback|forward|link)$")
SQL_ERR = re.compile(r"(?i)(You have an error in your SQL syntax|SQLSTATE\[|ORA-\d{5}|Unclosed quotation mark|PG::\w+Error|pg_query\(\)|sqlite3?\.OperationalError|SQLite3::|SQLITE_ERROR|SequelizeDatabaseError|SQLITE_\w+:|sequelize/lib/dialects|dialects/(sqlite|mysql|postgres)/query|sqlalchemy\.exc\.|psycopg2\.errors|org\.hibernate\.exception|java\.sql\.SQL\w*Exception|"
                     r"syntax error at or near|mysqli?_(query|fetch)|Microsoft OLE DB|ODBC SQL Server Driver|Incorrect syntax near|quoted string not properly terminated)")
EXTERNAL = "https://aegis-redirect-test.invalid/x"       # .invalid can never resolve, so nothing external is ever contacted


def _with(url: str, name: str, value: str) -> str:
    p = urlparse(url)
    q = [(k, value if k == name else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
    if name not in [k for k, _ in q]:
        q.append((name, value))
    return urlunparse((p.scheme, p.netloc, p.path, "", urlencode(q), ""))


def targets(res, cap=40):
    """(url-with-query, param) pairs from crawled URLs and GET forms."""
    out, seen = [], set()
    for u in res.pages:
        p = urlparse(u)
        for k, _ in parse_qsl(p.query, keep_blank_values=True):
            key = (p.path, k)
            if key not in seen:
                seen.add(key)
                out.append((u, k))
    for u in sorted(getattr(res, "api_urls", ())):                # GET API calls the page's JavaScript made (e.g. /rest/products/search?q=)
        p = urlparse(u)
        for k, _ in parse_qsl(p.query, keep_blank_values=True):
            if p.path.startswith("/socket.io"):
                continue
            key = (p.path, k)
            if key not in seen:
                seen.add(key)
                out.append((u, k))
    for base, names in res.params.items():
        for k in names:
            key = (urlparse(base).path, k)
            if key not in seen:
                seen.add(key)
                out.append((base, k))
    return out[:cap]


async def run(aud, client, res, label="anonymous", cap=40) -> list[Finding]:
    out: list[Finding] = []
    for url, name in targets(res, cap):
        canary = "aegis" + secrets.token_hex(3)
        try:
            base = await aud.get(url, client=client)
            if base is None or base.status_code >= 500:
                continue
            base_txt = base.text[:300_000]
            probe = canary + '"\'<' + canary[-3:] + ">"
            r = await aud.get(_with(url, name, probe), client=client)
            if r is not None and "html" in r.headers.get("content-type", "") and probe in r.text[:600_000]:
                out.append(Finding(title=f"Input '{name}' is reflected without encoding (possible XSS)", category="injection", severity="medium", asset=aud.host, source="aegis-probe",
                                   url=url.split("?")[0], rule_id=f"probe:reflect:{urlparse(url).path}:{name}", confidence="medium", verification=LIKELY, cwe=["CWE-79"],
                                   evidence=f"Sent a harmless marker containing quote and angle-bracket characters in '{name}' ({label} session); the response contained it unchanged.",
                                   impact="If the reflected context allows script, an attacker can run JavaScript in a victim's browser (session theft, actions as the user).",
                                   remediation="Encode output for its context (HTML-escape), use a template engine with auto-escaping, add a strict CSP."))
            r = await aud.get(_with(url, name, "1'"), client=client)
            if r is not None:
                m = SQL_ERR.search(r.text[:300_000])
                if m and not SQL_ERR.search(base_txt):
                    out.append(Finding(title=f"Parameter '{name}' triggers a database error (possible SQL injection)", category="injection", severity="high", asset=aud.host, source="aegis-probe",
                                       url=url.split("?")[0], rule_id=f"probe:sqli:{urlparse(url).path}:{name}", confidence="medium", verification=LIKELY, cwe=["CWE-89"],
                                       evidence=f"Appending a single quote to '{name}' made the page print a database error ({m.group(0)[:60]}). The unmodified request did not.",
                                       impact="An attacker may read or change the database.",
                                       remediation="Use parameterised queries / prepared statements for every database call; never build SQL by string concatenation. Hide database errors from users."))
            if REDIRECT_PARAM.match(name):
                client.follow_redirects = False
                aud.g.check_url(_with(url, name, EXTERNAL).split("?")[0])
                await aud.g.throttle()
                orig = dict(parse_qsl(urlparse(url).query)).get(name, "")
                tries = [(EXTERNAL, "")]
                if orig.startswith(("http://", "https://")):          # the app allow-lists some address: test the classic substring bypasses with that very address
                    tries += [(f"https://aegis-redirect-test.invalid/?{orig}", " (bypasses the allow-list: the check only looks for an approved address anywhere in the text)"),
                              (f"https://aegis-redirect-test.invalid/#{orig}", " (bypasses the allow-list via the fragment)")]
                rr, loc, how = None, "", ""
                for val, how in tries:
                    aud.g.check_url(_with(url, name, val).split("?")[0])
                    await aud.g.throttle()
                    rr = await client.get(_with(url, name, val), follow_redirects=False)
                    loc = rr.headers.get("location", "")
                    if rr.is_redirect and urlparse(loc).hostname == "aegis-redirect-test.invalid":
                        break
                if rr is not None and rr.is_redirect and urlparse(loc).hostname == "aegis-redirect-test.invalid":
                    out.append(Finding(title=f"Open redirect via parameter '{name}'", category="injection", severity="medium", asset=aud.host, source="aegis-probe",
                                       url=url.split("?")[0], rule_id=f"probe:redirect:{urlparse(url).path}:{name}", confidence="high", verification=CONF, cwe=["CWE-601"],
                                       evidence=f"{rr.status_code} Location: {loc}{how}", impact="Attackers can send victims a trusted-looking link that lands on a phishing site.",
                                       remediation="Only redirect to relative paths or to an allow-list of known hosts."))
        except ScopeError:
            continue
        except Exception:      # one broken URL must not stop the rest; absence of results is reported via the check's own status
            continue
    return out
