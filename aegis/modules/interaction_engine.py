"""Controlled interaction testing ("Mode B"): the tests that need more than GET requests.

Runs ONLY when (1) the profile is advanced and approved, (2) the operator ticked the write-test approval, and (3) the manifest says
`"disposable": true` - i.e. the records named in it are throw-away test data seeded for this assessment. Every state-changing request is
limited to those records, carries a visible marker (AEGIS-TEST-xxxx), is verified by re-reading as the OWNER, and is restored afterwards.
DELETE is run last, only with `"allow_delete": true`, and the manifest's `reset` request (if any) is called before and after.
Without the write approval only the read-only part runs (the access matrix: each identity GETs each resource).

Evidence kept: identity, method, URL, status, size. Response BODIES, tokens and cookies are never stored.

Tests: access matrix (BOLA/IDOR with ground truth) - write/delete by non-owners - mass assignment - CSRF acceptance - account enumeration - SSRF callback.
Not covered (reported as not run): business logic, OAuth/SAML/MFA, file upload, WebSocket.
"""
from __future__ import annotations

import json
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urljoin, urlparse

from ..models import Finding, Verification as V
from ..scope import ScopeError
from . import auth, crawler, identity_matrix as im

MARK = "AEGIS-TEST-"
MAX_REQUESTS = 250
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class Engine:
    def __init__(self, aud, sessions: dict, manifest: dict, write_ok: bool):
        self.aud, self.sessions, self.man, self.write_ok = aud, sessions, manifest, write_ok
        self.matrix = im.parse(manifest, list(sessions))
        self.n = 0
        self.evidence: list[dict] = []
        self.findings: list[Finding] = []
        self.notes: list[str] = []
        self.table: dict = {}
        self.restore_failed: list[str] = []

    # ------------------------------------------------------------------ plumbing
    def _url(self, u: str) -> str:
        return u if u.startswith("http") else urljoin(self.aud.base + "/", u.lstrip("/"))

    async def call(self, who: str, req: dict, client=None, headers: dict | None = None, read: bool = False):
        m = req["method"]
        if m in WRITE_METHODS and not read:
            if not self.write_ok:
                raise ScopeError("state-changing request refused: write testing is not approved")
            self.aud.g.require_profile("advanced")
        url = self._url(req["url"])
        # every URL here was written into the manifest by the operator (including reset/delete addresses): they are not filtered like crawled links
        self.n += 1
        if self.n > MAX_REQUESTS:
            raise ScopeError(f"request budget of {MAX_REQUESTS} reached")
        kw = {}
        if "json" in req:
            kw["json"] = req["json"]
        if headers:
            kw["headers"] = headers
        if client is not None:
            r = await self.aud.get(url, method=m, client=client, **kw)
        elif who == im.ANON:
            async with auth._new_client(verify=not self.aud.auth_cfg.allow_invalid_tls) as c:
                r = await self.aud.get(url, method=m, client=c, **kw)
        else:
            r = await self.aud.get(url, method=m, client=self.sessions[who].client, **kw)
        self.evidence.append({"identity": who, "method": m, "url": url, "status": r.status_code if r is not None else None, "bytes": len(r.content) if r is not None else 0})
        return r

    @staticmethod
    def allowed(r) -> bool:
        """Did the server really hand over / accept it? (2xx, not a login page, no GraphQL errors, not an empty data object)"""
        if r is None or not (200 <= r.status_code < 300):
            return False
        if "json" in r.headers.get("content-type", "").lower():
            try:
                j = r.json()
            except ValueError:
                return False
            if isinstance(j, dict):
                if j.get("errors"):
                    return False
                if isinstance(j.get("data"), dict) and all(v is None for v in j["data"].values()):
                    return False
            return True
        return not auth._is_login_like(r.text[:200_000])

    def add(self, rule, title, sev, who, url, evidence, impact, fix, cwe, ver=V.CONFIRMED.value, conf="high"):
        self.findings.append(Finding(title=title, category="access-control", severity=sev, asset=self.aud.host, source="aegis-interaction", url=url, rule_id=rule,
                                     confidence=conf, verification=ver, cwe=cwe, evidence=evidence, impact=impact, remediation=fix))

    @staticmethod
    def _field(r, name):
        try:
            return r.json().get(name)
        except Exception:
            return None

    # ------------------------------------------------------------------ the tests
    async def reset(self, tag):
        rq = self.man.get("reset")
        if rq and self.write_ok:
            r = await self.call(im.ANON, im._req(rq))
            self.notes.append(f"test data reset {tag}: HTTP {r.status_code if r is not None else 'no answer'}")

    async def read_matrix(self):
        M = self.matrix
        for res in M.resources:
            if not res.read:
                continue
            row = {}
            is_query = res.read["method"] == "POST" and isinstance(res.read.get("json"), dict) and "query" in res.read["json"]     # a GraphQL query only reads
            if res.read["method"] != "GET" and not is_query and not self.write_ok:
                self.notes.append(f"'{res.name}': read request uses {res.read['method']}: needs the write approval, skipped")
                continue
            for who in M.identities + [im.ANON]:
                r = await self.call(who, res.read, read=True)
                ok = self.allowed(r)
                exp = M.may_read(who, res)
                row[who] = ("allowed" if ok else "denied") + ("" if ok == exp else "  <-- UNEXPECTED")
                if ok and not exp and await self._catch_all(who, res, r):
                    row[who] = "answered, but identical to an answer for a non-existent id (catch-all page): ignored"
                    continue
                if ok and not exp:
                    anon = who == im.ANON
                    kinds = self._sensitive_kinds(r.text)
                    self.add(f"access:bola-confirmed:{res.name}:{who}", f"{'Anonymous visitor' if anon else 'Account ' + repr(who)} can read '{res.name}' owned by '{res.owner}'",
                             "high", who, self._url(res.read["url"]),
                             f"Ground truth: '{res.name}' is a seeded test record owned by '{res.owner}'; '{who}' is not allowed to read it. "
                             f"The server answered {r.status_code} ({len(r.content)} bytes) to '{who}'. Content not stored."
                             + (f" The answer contains: {', '.join(kinds)} (excessive data exposure on top of the access flaw)." if kinds else ""),
                             "Anyone with this access can read other people's records by calling the address or API directly.",
                             "Check on the server, for every request, that the signed-in user owns or may see THAT record (and require login at all). Do not rely on hidden ids or on the interface hiding links.",
                             ["CWE-639", "CWE-862" if anon else "CWE-285"])
                if not ok and exp and who == res.owner:
                    self.notes.append(f"owner '{who}' was denied '{res.name}': the manifest or the test data may be wrong")
            self.table[res.name] = row

    async def _catch_all(self, who, res, r) -> bool:
        """An 'unexpected' answer is not evidence if the same identity gets a similar answer for an id that cannot exist (single-page-app / default page)."""
        from . import access
        sl = access._slots(self._url(res.read["url"]))
        if not sl or res.read["method"] != "GET":
            return False
        far = await self.call(who, {**res.read, "url": access._with_id(self._url(res.read["url"]), sl[0], access.FAR_ID)}, read=True)
        return self.allowed(far) and auth._similar(r.text, far.text)

    @staticmethod
    def _sensitive_kinds(text: str) -> list[str]:
        k = []
        if re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", text):
            k.append("e-mail addresses")
        if re.search(r"(?<!\d)(?:\+?\d[\d\s-]{8,13}\d)(?!\d)", text):
            k.append("phone-number-like values")
        if re.search(r'(?i)"(password|passwd|hash|secret|token|api_?key|card|iban|ssn)\w*"\s*:', text):
            k.append("password/token/secret-like fields")
        return k

    async def _write_body(self, res, value):
        body = json.loads(json.dumps(res.write.get("json", {})))
        body[res.write["field"]] = value
        return {**res.write, "json": body}

    async def write_matrix(self):
        if not self.write_ok:
            return
        M = self.matrix
        for res in M.resources:
            if not (res.write and res.read and res.write.get("field")):
                continue
            fld = res.write["field"]
            before = await self.call(res.owner, res.read)
            orig = self._field(before, fld)
            if orig is None:
                self.notes.append(f"'{res.name}': could not read field '{fld}' as the owner, write tests skipped")
                continue
            m0 = MARK + secrets.token_hex(3)
            await self.call(res.owner, await self._write_body(res, m0))
            chk = await self.call(res.owner, res.read)
            if self._field(chk, fld) != m0:
                self.notes.append(f"'{res.name}': the owner's own write did not take effect, so a non-owner write cannot be judged; skipped")
                continue
            await self.call(res.owner, await self._write_body(res, orig))
            for who in [i for i in M.identities + [im.ANON] if not M.may_write(i, res)]:
                m1 = MARK + secrets.token_hex(3)
                r = await self.call(who, await self._write_body(res, m1))
                chk = await self.call(res.owner, res.read)
                if self._field(chk, fld) == m1:
                    self.add(f"access:write-bola:{res.name}:{who}", f"{'Anonymous visitor' if who == im.ANON else 'Account ' + repr(who)} can CHANGE '{res.name}' owned by '{res.owner}'", "critical", who, self._url(res.write["url"]),
                             f"Ground truth: seeded test record owned by '{res.owner}'. A {res.write['method']} sent as '{who}' changed field '{fld}' (marker {m1}); the owner re-read it and saw the marker. HTTP {r.status_code}.",
                             "Anyone with this access can alter or corrupt other people's records (marks, attendance, orders...).",
                             "Authorise every write on the server against the record's owner/role; never trust the id in the request.", ["CWE-639", "CWE-862"])
                    back = await self.call(res.owner, await self._write_body(res, orig))
                    if not self.allowed(back):
                        self.restore_failed.append(res.name)
                elif self.allowed(r):
                    self.notes.append(f"'{res.name}': '{who}' got HTTP {r.status_code} for a write but the owner saw no change (accepted without effect: review manually)")

    async def delete_matrix(self):
        if not (self.write_ok and self.man.get("allow_delete")):
            return
        M = self.matrix
        for res in M.resources:
            if not (res.delete and res.read):
                continue
            for who in [i for i in M.identities + [im.ANON] if not M.may_write(i, res)]:
                r = await self.call(who, res.delete)
                chk = await self.call(res.owner, res.read)
                if not self.allowed(chk):
                    self.add(f"access:delete-bola:{res.name}:{who}", f"{'Anonymous visitor' if who == im.ANON else 'Account ' + repr(who)} can DELETE '{res.name}' owned by '{res.owner}'", "critical", who, self._url(res.delete["url"]),
                             f"Ground truth: seeded test record owned by '{res.owner}'. A {res.delete['method']} sent as '{who}' returned {r.status_code}; the owner can no longer read it.",
                             "Anyone with this access can destroy other people's records.", "Authorise deletes against the record's owner/role on the server.", ["CWE-639", "CWE-862"])
                    break                                                         # the record is gone: further attempts would prove nothing
        self.notes.append("DELETE tests destroy the test record: the manifest's reset request (if given) restores it")

    async def mass_assignment(self):
        pf = self.man.get("profile")
        if not (pf and self.write_ok):
            return
        who, rd, wr = pf["identity"], im._req(pf["read"]), im._req(pf["write"])
        safe, priv = pf.get("safe_field", "nickname"), pf.get("privileged", {})
        before = await self.call(who, rd)
        try:
            orig = before.json()
        except Exception:
            self.notes.append("mass assignment: profile not readable as JSON, skipped"); return
        unwrap = pf.get("unwrap")
        if unwrap and isinstance(orig, dict):
            orig = orig.get(unwrap) or {}
        body = {**pf.get("base_json", {}), safe: pf.get("safe_value", MARK + secrets.token_hex(3)), **priv}
        await self.call(who, {**wr, "json": body})
        after = await self.call(who, rd)
        try:
            now = after.json()
            if unwrap and isinstance(now, dict):
                now = now.get(unwrap) or {}
        except Exception:
            now = {}
        hit = [k for k, v in priv.items() if now.get(k) == v and orig.get(k) != v]
        for k in hit:
            self.add(f"access:mass-assignment:{k}", f"Profile update accepts the protected field '{k}' (mass assignment)", "critical" if k.lower() in ("role", "is_admin", "admin", "permissions") else "high", who, self._url(wr["url"]),
                     f"As '{who}', a {wr['method']} containing '{k}'={json.dumps(priv[k])} changed the stored value (was {json.dumps(orig.get(k))}). Marker field '{safe}' used for the harmless part.",
                     "A user can give themselves higher rights or change fields only staff should control.", "Accept only an allow-list of fields on update; ignore or reject everything else (never bind the request body straight onto the record).", ["CWE-915"])
        restore = {**pf.get("base_json", {}), safe: orig.get(safe), **{k: orig.get(k) for k in priv}}
        back = await self.call(who, {**wr, "json": restore})
        if hit and not self.allowed(back):
            self.restore_failed.append("profile of " + who)

    async def csrf(self):
        c = self.man.get("csrf")
        if not (c and self.write_ok):
            return
        res = next((r for r in self.matrix.resources if r.name == c.get("resource")), None)
        who = c.get("identity") or (res.owner if res else None)
        if not (res and res.write and res.read and who in self.sessions):
            self.notes.append("csrf: resource/identity not found in manifest, skipped"); return
        s, fld = self.sessions[who], res.write["field"]
        cookies = {k: v for k, v in auth._cookie_dict(s.client).items()}
        if not cookies:
            self.notes.append("csrf: this session uses a token header, not cookies: browsers do not attach those automatically, so CSRF does not apply")
            return
        before = await self.call(who, res.read)
        orig = self._field(before, fld)
        m = MARK + secrets.token_hex(3)
        async with auth._new_client(verify=not self.aud.auth_cfg.allow_invalid_tls) as foreign:
            foreign.cookies.update(cookies)
            r = await self.call(who, await self._write_body(res, m), client=foreign, headers={"Origin": "https://evil.example", "Referer": "https://evil.example/page"})
        chk = await self.call(who, res.read)
        if self._field(chk, fld) == m:
            ss = [x.lower() for x in s.login_set_cookies]
            strict = bool(ss) and all(("samesite=strict" in x or "samesite=lax" in x) for x in ss)
            self.add(f"access:csrf-confirmed:{res.name}", f"Server accepts a write sent from a foreign website (CSRF) on {urlparse(self._url(res.write['url'])).path}", "medium" if strict else "high", who, self._url(res.write["url"]),
                     f"A {res.write['method']} carrying only the session cookie and Origin 'https://evil.example' (no token) changed '{fld}' (marker {m}), HTTP {r.status_code}. "
                     + ("The login cookie is SameSite Lax/Strict, which stops most browsers sending it cross-site, so practical risk is lower." if strict else "The login cookie has no SameSite protection, so browsers will send it from a foreign site."),
                     "An attacker's web page can make a logged-in visitor's browser change their data without them knowing.",
                     "Require an anti-CSRF token (or check Origin/Referer) on every state-changing request, and set session cookies SameSite=Lax or Strict.", ["CWE-352"],
                     ver=V.LIKELY.value if strict else V.CONFIRMED.value)
        if self._field(chk, fld) != orig and orig is not None:
            await self.call(who, await self._write_body(res, orig))

    async def enumeration(self):
        e = self.man.get("enumeration")
        if not (e and self.write_ok):
            return
        uk, pk = e.get("user_key", "username"), e.get("pass_key", "password")
        wrong = "Wrong-" + secrets.token_hex(6)
        ghost = "aegis-nobody-" + secrets.token_hex(4)
        a = await self.call(im.ANON, {"method": "POST", "url": e["url"], "json": {uk: e["known_user"], pk: wrong}})
        b = await self.call(im.ANON, {"method": "POST", "url": e["url"], "json": {uk: ghost, pk: wrong}})
        if a is None or b is None:
            return
        norm = lambda r, u: re.sub(r"\s+", " ", r.text.replace(u, "<u>"))[:300]    # noqa: E731
        if a.status_code != b.status_code or norm(a, e["known_user"]) != norm(b, ghost):
            self.add("auth:enumeration", "Login answers differently for existing and non-existing usernames (account enumeration)", "medium", im.ANON, self._url(e["url"]),
                     f"Same wrong password: an existing user got HTTP {a.status_code} ({len(a.content)} bytes), a random non-existent user got HTTP {b.status_code} ({len(b.content)} bytes) with different wording. Only two failed logins were sent.",
                     "Attackers can build a list of valid usernames, then target them with password guessing or phishing.", "Return the same status, message and timing for unknown user and wrong password.", ["CWE-204"], ver=V.CONFIRMED.value)

    async def login_sqli(self):
        e = self.man.get("enumeration")
        if not (e and self.write_ok):
            return
        from .probes import SQL_ERR
        uk, pk = e.get("user_key", "username"), e.get("pass_key", "password")
        base = await self.call(im.ANON, {"method": "POST", "url": e["url"], "json": {uk: "aegis-nobody-" + secrets.token_hex(3), pk: "Wrong-" + secrets.token_hex(4)}})
        r = await self.call(im.ANON, {"method": "POST", "url": e["url"], "json": {uk: "aegis'" + secrets.token_hex(2), pk: "Wrong-" + secrets.token_hex(4)}})
        if r is not None and base is not None:
            self.notes.append(f"login quote test: normal wrong login HTTP {base.status_code}, quote login HTTP {r.status_code} ({len(r.content)} bytes)")
            m = SQL_ERR.search(r.text[:300_000]) or (SQL_ERR.search(r.content.decode('utf-8', 'ignore')[:300_000]))
            if m and not SQL_ERR.search(base.text[:300_000]):
                self.add(f"probe:sqli-login:{urlparse(self._url(e['url'])).path}", f"The login '{uk}' field triggers a database error (possible SQL injection on login)", "critical", im.ANON, self._url(e["url"]),
                         f"A single quote inside the '{uk}' value made the login answer print a database error ({m.group(0)[:60]}); a normal wrong login did not. AEGIS did NOT try to bypass the login.",
                         "An attacker may log in as anyone (including the administrator) or read the database.",
                         "Use parameterised queries / prepared statements for the login lookup; never build SQL by joining strings; hide database errors from users.", ["CWE-89"], ver=V.LIKELY.value, conf="medium")

    async def registration(self):
        rg = self.man.get("registration")
        if not (rg and self.write_ok):
            return
        body = {k: (v.replace("{rand}", secrets.token_hex(4)) if isinstance(v, str) else v) for k, v in rg.get("json", {}).items()}
        priv = rg.get("privileged", {})
        r = await self.call(im.ANON, {"method": "POST", "url": rg["url"], "json": {**body, **priv}})
        try:
            j = r.json()
        except Exception:
            return
        flat = {}
        for d in (j, j.get("data") if isinstance(j, dict) else None, j.get("user") if isinstance(j, dict) else None):
            if isinstance(d, dict):
                flat.update(d)
        got = [k for k, v in priv.items() if flat.get(k) == v]
        for k in got:
            self.add(f"access:mass-assignment:registration:{k}", f"Sign-up accepts the protected field '{k}' (mass assignment): anyone can create an account with '{k}' = {json.dumps(priv[k])}", "critical", im.ANON, self._url(rg["url"]),
                     f"A sign-up request that also contained '{k}'={json.dumps(priv[k])} was accepted and the answer shows the account was created with that value (throw-away account, HTTP {r.status_code}).",
                     "Anyone can register as an administrator or with other protected attributes.", "Accept only an allow-list of fields at sign-up and set role/permission fields only on the server.", ["CWE-915"])

    async def ssrf(self):
        s = self.man.get("ssrf")
        if not (s and self.write_ok):
            return
        token = secrets.token_hex(8)
        hits = []

        class CB(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path); self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
            def log_message(self, *a): pass
        srv = ThreadingHTTPServer(("127.0.0.1", 0), CB)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            cb = f"http://127.0.0.1:{srv.server_port}/aegis-ssrf/{token}"
            req = {**im._req(s["request"]), "json": {s.get("field", "url"): cb}}
            r = await self.call(s.get("identity") or im.ANON, req)
            import asyncio
            for _ in range(20):
                if any(token in h for h in hits):
                    break
                await asyncio.sleep(0.25)
        finally:
            srv.shutdown(); srv.server_close()
        if any(token in h for h in hits):
            self.add("ssrf:callback", f"Server fetched an address supplied by the user (SSRF) via {urlparse(self._url(req['url'])).path}", "high", s.get("identity") or im.ANON, self._url(req["url"]),
                     "AEGIS started a tiny listener on its own machine and asked the application to fetch it; the listener was contacted by the application (token matched). HTTP " + str(r.status_code if r is not None else "?"),
                     "The application can be made to request internal addresses (cloud metadata, admin panels, databases) on an attacker's behalf.", "Allow-list the hosts the feature may fetch, block private/link-local ranges after DNS resolution, and do not follow redirects.", ["CWE-918"])
        else:
            self.notes.append("ssrf: no call-back received. This only proves anything when the target can reach this computer (lab, LAN or staging on the same network); remote sites need an external call-back service")

    async def run(self):
        await self.reset("before")
        try:
            await self.read_matrix()
            await self.write_matrix()
            await self.csrf()
            await self.mass_assignment()
            await self.enumeration()
            await self.login_sqli()
            await self.registration()
            await self.ssrf()
            await self.delete_matrix()
        finally:
            await self.reset("after")
        if self.restore_failed:
            self.notes.append("COULD NOT RESTORE: " + ", ".join(self.restore_failed) + " - reset the test data by hand")
        return self


async def run(aud, sessions: dict) -> tuple[list[Finding], str, dict]:
    """Entry point from WebAuditor.check_auth. Returns (findings, summary text, access-matrix table)."""
    cfg = aud.auth_cfg
    ok_sessions = {k: v[0] for k, v in sessions.items()}
    if not cfg.manifest:
        return [], "no test manifest supplied: ownership is unknown, so access findings stay 'needs manual check'", {}
    try:
        eng = Engine(aud, ok_sessions, cfg.manifest, bool(cfg.write_approved and cfg.manifest.get("disposable") is True and aud.profile == "advanced"))
    except ValueError as e:
        return [], f"manifest not usable: {e}", {}
    if cfg.write_approved and not eng.write_ok:
        eng.notes.append("write tests NOT run: they need profile advanced and a manifest with \"disposable\": true")
    elif not cfg.write_approved:
        eng.notes.append("read-only matrix only: write/delete/CSRF/mass-assignment/enumeration/SSRF tests need the write-test approval")
    await eng.run()
    return eng.findings, f"identity matrix: {len(eng.matrix.resources)} resources x {len(eng.matrix.identities) + 1} identities, {eng.n} requests. " + " | ".join(eng.notes), eng.table
