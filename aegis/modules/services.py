"""Services that stand next to the web pages (advanced profile): WebSockets, AI model and MCP endpoints, login-provider settings, payment webhooks, Firebase, gRPC and HTTP/2, limits that a header can reset,
filters, templates in the proxy, old TLS flaws, and answers that differ from the API description.
Each test first shows how the service behaves normally. Requests that write (webhook events, a sign-up at Firebase) run only on a target marked disposable with write tests approved, and are undone where that is possible."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from urllib.parse import quote, urljoin, urlparse

from .. import lint
from ..models import Finding
from ..models import Verification as V
from ..scope import ScopeError
from . import access, auth, crawler, wire

KEY = re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|AIza[\w-]{20,}|sk_(live|test)_\w{10,}|gh[pousr]_\w{20,}|AKIA\w{12,}|hf_\w{20,})")
SECRET_NAME = re.compile(r"(?i)secret|passw|private|_token|service.?account|connection.?string")
SECRET_VALUE = re.compile(r"://[^/\s:@]+:[^/\s:@]+@")
FOREIGN = "https://aegis-other-site.example"


class Services:
    def __init__(self, aud):
        cfg = aud.auth_cfg
        self.aud, self.base, self.out, self.rules, self.n, self.notes = aud, aud.base, [], set(), 0, []
        self.disposable = bool(cfg and cfg.write_approved and (cfg.manifest or {}).get("disposable") is True)
        self.verify = not (cfg and cfg.allow_invalid_tls)

    async def ask(self, url, method="GET", **kw):
        """Always as a visitor without cookies or login."""
        self.n += 1
        async with auth._new_client(verify=self.verify) as c:
            try:
                return await self.aud.get(url, method=method, client=c, max_redirects=0, **kw)
            except ScopeError:
                return None

    def add(self, rule, title, sev, url, ev, impact, fix, cwe, ver=V.CONFIRMED.value, cat="api"):
        if rule not in self.rules:
            self.rules.add(rule)
            self.out.append(Finding(title=title, category=cat, severity=sev, asset=self.aud.host, source="aegis-services", url=url, rule_id=rule, confidence="high", verification=ver, cwe=cwe, evidence=ev, impact=impact, remediation=fix))

    def text(self) -> str:
        res = self.aud.crawl_res
        return "\n".join([self.aud.home_text] + (list(res.texts.values()) if res else []))[:3_000_000]

    def posts(self, rx) -> list[dict]:
        res = self.aud.crawl_res
        return [f for f in (res.forms if res else []) if f["method"] == "post" and re.search(rx, urlparse(f["action_url"]).path, re.I)]

    # ------------------------------------------------------------ WebSocket
    async def sockets(self):
        res = self.aud.crawl_res
        found = [urlparse(u).path for u in re.findall(r"wss?://[^\s\"'<>`]+", self.text()) if urlparse(u).netloc in ("", urlparse(self.base).netloc)] + re.findall(r"(?:[\"'`\s(])(/[\w./-]*(?:\bws|websocket|socket)\b[\w/-]*)", self.text())
        found += [urlparse(u).path for u in (res.api_urls if res else []) if re.search(r"(?i)/(ws|websocket|socket)s?\b", u)] + ["/ws"]
        cookie = next(("; ".join(f"{c.name}={c.value}" for c in s.client.cookies.jar) for s, _ in self.aud._auth.values() if s.client and len(list(s.client.cookies.jar))), "")
        for p in list(dict.fromkeys(x for x in found if x and ".js" not in x))[:6]:
            self.n += 2
            own, _ = await wire.websocket(self.aud, p, self.base, cookie)
            if own != 101:
                continue
            code, first = await wire.websocket(self.aud, p, FOREIGN, cookie)
            anon, _ = await wire.websocket(self.aud, p, self.base) if cookie else (own, b"")
            if code == 101:
                self.add(f"ws:any-origin:{p}", f"{p}: any other website may open this WebSocket", "high" if cookie and anon != 101 else "medium", self.base + p, "The connection was opened although the request named a foreign website as its origin" + (", and it carried the test account's cookie." if cookie else ".") + (" A visitor without login gets in as well." if anon == 101 else ""),
                         "A prepared website can talk to this service in the name of its visitors and read the answers.", "Compare the Origin header with your own address before accepting, and ask for a login token inside the connection.", ["CWE-1385"], V.CONFIRMED.value if cookie else V.LIKELY.value)

    # ------------------------------------------------------------ AI endpoints
    async def models(self):
        res = self.aud.crawl_res
        known = [f["action_url"] for f in self.posts(r"chat/completions|/generate$|/completions$")] + [u for u in (res.api_urls if res else []) if "completions" in u]
        for u in list(dict.fromkeys([k.split("?")[0] for k in known] + [self.base + "/v1/chat/completions"]))[:3]:
            q = lambda **k: self.ask(u, "POST", json={"messages": [{"role": "user", "content": "hello"}], "max_tokens": 1, **k})      # noqa: E731, B023 - one word, so it costs next to nothing
            r = await q()
            wrong = await q(model="aegis-no-such-model")
            for x in (r, wrong):
                if x is not None and KEY.search(x.text[:20_000]):
                    self.add(f"llm:key-leak:{urlparse(u).path}", "An error message of the AI endpoint shows the provider's API key", "critical", u, "A request for a model that does not exist was answered with an error text that contains a key. The key is not stored.", "Whoever has the key can use the AI account at the owner's cost.",
                             "Replace the key now. Return a general error, and keep the provider's own error text in the server's log.", ["CWE-209", "CWE-532"], cat="secrets")
            good = next((x for x in (r, wrong) if x is not None and x.status_code == 200 and '"choices"' in x.text), None)
            if good is None:
                continue
            many = [await q() for _ in range(8)] if self.disposable else []
            free = bool(many) and all(x is not None and x.status_code == 200 for x in many)
            self.add(f"llm:open:{urlparse(u).path}", "The AI model endpoint answers anybody, without a login", "high", u, "A question without any login or key was answered by the model." + (" Eight more in a row were answered too, so no limit was noticed." if free else ""), "Strangers can use the paid AI account, and run up a large bill.",
                     "Ask for a login or a key, set a limit per user and a maximum length for questions and answers.", ["CWE-306", "CWE-770"])

    async def tools(self):
        for u in list(dict.fromkeys([f["action_url"].split("?")[0] for f in self.posts(r"/mcp\b")] + [self.base + "/mcp"]))[:2]:
            async def rpc(m, params=None, n=1, **h):
                return await self.ask(u, "POST", json={"jsonrpc": "2.0", "id": n, "method": m, **({"params": params} if params else {})}, headers={"Accept": "application/json, text/event-stream", **h})      # noqa: B023
            hello = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "aegis", "version": "1"}}
            r = await rpc("initialize", hello)
            if r is None or r.status_code != 200 or "protocolVersion" not in r.text and "serverInfo" not in r.text and '"result"' not in r.text:
                continue
            sid = {"Mcp-Session-Id": r.headers["mcp-session-id"]} if "mcp-session-id" in r.headers else {}
            t = await rpc("tools/list", None, 2, **sid)
            names = re.findall(r'"name"\s*:\s*"([\w.-]{1,40})"', t.text[:50_000]) if t is not None and t.status_code == 200 else []
            if names:
                self.add(f"mcp:open:{urlparse(u).path}", "A tool server for AI assistants (MCP) can be used by anybody", "high", u, f"Without a login the server lists its tools: {', '.join(names[:8])}. AEGIS did not call any of them.", "Strangers can run these tools, for example read files or query data.",
                         "Ask for a login token on every request and publish the protected-resource metadata, so that clients know where to log in.", ["CWE-306"])
            o = await rpc("initialize", hello, 3, Origin=FOREIGN)
            if o is not None and o.status_code == 200 and '"result"' in o.text:
                self.add(f"mcp:any-origin:{urlparse(u).path}", "The tool server (MCP) accepts requests from foreign websites", "medium", u, "A request that named a foreign website as its origin was accepted.", "A prepared website can reach a tool server on the visitor's own computer or network.", "Check the Origin header against a fixed list, and listen on 127.0.0.1 when the server is only for this machine.", ["CWE-346", "CWE-350"])

    # ------------------------------------------------------------ login provider
    async def provider(self):
        r = await self.ask(self.base + "/.well-known/openid-configuration")
        try:
            d = r.json() if r is not None and r.status_code == 200 else {}
        except ValueError:
            d = {}
        if not isinstance(d, dict) or "issuer" not in d:
            return
        bad, algs = [], [str(a) for a in d.get("id_token_signing_alg_values_supported") or []]
        if "none" in [a.lower() for a in algs]:
            bad.append("tokens without a signature are allowed ('none')")
        if any(a.startswith("HS") for a in algs):
            bad.append("tokens signed with a shared password are allowed (HS256)")
        flows = " ".join(map(str, d.get("grant_types_supported") or []))
        bad += [f"the outdated '{g}' login flow is on" for g in ("implicit", "password") if g in flows.split()]
        if d.get("authorization_endpoint") and "S256" not in (d.get("code_challenge_methods_supported") or []):
            bad.append("the protection of the login code (PKCE S256) is not offered")
        host = urlparse(self.base).netloc
        if urlparse(str(d["issuer"])).netloc != host:
            bad.append("the issuer name does not fit the address of this document")
        plain = [k for k, v in d.items() if isinstance(v, str) and v.startswith("http://") and urlparse(v).netloc not in ("", host)]
        if plain:
            bad.append(f"unencrypted addresses: {', '.join(plain[:4])}")
        ju = str(d.get("jwks_uri") or "")
        k = await self.ask(ju if urlparse(ju).netloc == host else self.base + (urlparse(ju).path or "/jwks.json"))
        try:
            keys = [x for x in k.json().get("keys", []) if isinstance(x, dict)] if k is not None and k.status_code == 200 else []
        except (ValueError, AttributeError):
            keys = []
        small = [n for x in keys if x.get("kty") == "RSA" and x.get("n") and (n := len(access._b64(x["n"])) * 8) < 2048]
        bad += [f"a signing key has only {small[0]} bits"] if small else []
        if [x for x in keys if not x.get("kid")]:
            bad.append("signing keys have no name (kid)")
        if bad:
            serious = small or "none" in [a.lower() for a in algs]
            self.add("oidc:weak-settings", f"Weak settings at the login provider ({len(bad)})", "high" if serious else "medium" if len(bad) > 1 else "low", self.base + "/.well-known/openid-configuration", "The published settings say: " + "; ".join(bad) + ".", "Login tokens are easier to forge or to steal.",
                     "Allow only RS256/ES256/EdDSA, switch off the implicit and password flows, require PKCE S256, use HTTPS addresses and keys of at least 2048 bits with a kid.", ["CWE-327", "CWE-287"], cat="session")

    # ------------------------------------------------------------ webhooks
    async def webhooks(self):
        if not self.disposable:
            self.notes.append("webhooks not tested (writing tests needed)")
            return
        for f in self.posts(r"web-?hook|/hooks?/|callback|/ipn\b")[:4]:
            u, path = f["action_url"], urlparse(f["action_url"]).path
            body = json.dumps({x["name"]: x.get("value") or ("aegis.test" if x["name"] == "type" else 1) for x in f["inputs"] if x["name"]} or {"type": "aegis.test"}).encode()
            wrong = "0" * 64
            for head, form in (("X-Signature", "{}"), ("X-Hub-Signature-256", "sha256={}"), ("X-Webhook-Signature", "{}"), ("Stripe-Signature", "t=1,v1={}")):
                async def send(sig):
                    return await self.ask(u, "POST", content=body, headers={"Content-Type": "application/json", **({head: form.format(sig) if sig else ""} if sig is not None else {})})      # noqa: B023
                r = await send(wrong)
                if r is None or r.status_code not in (400, 401, 403):
                    continue
                how = []
                if (x := await send(None)) is not None and x.status_code < 300:
                    how.append("without any signature")
                if (x := await send("")) is not None and x.status_code < 300:
                    how.append("with an empty signature")
                if (x := await send(hmac.new(b"", body, hashlib.sha256).hexdigest())) is not None and x.status_code < 300:
                    how.append("signed with an empty password")
                for c in "0123456789abcdef" if not how else "":
                    if (x := await send(c)) is not None and x.status_code < 300:
                        how.append("with only the first character of the signature")
                        break
                if how:
                    self.add(f"webhook:signature:{path}", f"{path}: messages from outside are believed without a valid signature", "critical", u, f"A test message with a wrong {head} is refused, but the same message was accepted {', '.join(how)}.", "Anyone can report invented payments or events.",
                             "Refuse a message when the signature is missing, empty or not exactly the right length; compare in constant time; refuse to start without a secret.", ["CWE-347", "CWE-345"])
                    break

    # ------------------------------------------------------------ Firebase
    def firebase_config(self) -> dict:
        t = self.text()
        grab = lambda *n: next((m.group(1) for k in n if (m := re.search(rf"[\"']?{k}[\"']?\s*:\s*[\"']([^\"']{{3,200}})[\"']", t))), "")      # noqa: E731
        c = {"api_key": grab("apiKey") if "AIza" in t else "", "project": grab("projectId"), "bucket": grab("storageBucket"), "database": grab("databaseURL"), "app_id": grab("appId")} if "projectId" in t or "firebase" in t.lower() else {}
        return {**{k: v for k, v in c.items() if v}, **(self.aud.crawl_opts.get("firebase") or {})}

    async def firebase(self):
        c = self.firebase_config()
        if not c:
            return
        host = lambda k, d: str(c.get(k) or c.get("host") or d).rstrip("/")      # noqa: E731
        key, prj = str(c.get("api_key", "")), str(c.get("project", ""))
        jobs = {"database": self.fb_database(str(c.get("database") or "").rstrip("/")), "documents": self.fb_documents(host("firestore_host", "https://firestore.googleapis.com"), prj), "files": self.fb_files(host("storage_host", "https://firebasestorage.googleapis.com"), str(c.get("bucket", ""))),
                "settings": self.fb_settings(host("config_host", "https://firebaseremoteconfig.googleapis.com"), c, key), "accounts": self.fb_accounts(host("auth_host", "https://identitytoolkit.googleapis.com"), key), "functions": self.fb_functions(str(c.get("functions") or "").rstrip("/"))}
        for name, co in jobs.items():
            try:
                await co
            except Exception as x:  # noqa: BLE001 - shown to the reader
                self.notes.append(f"Firebase {name}: FAILED ({type(x).__name__})")
        self.notes.append("Firebase settings found" + ("" if c.get("host") else "; Google's own addresses are tested only when they are in the approved scope"))

    async def fb_database(self, db):
        r = await self.ask(db + "/.json?shallow=true") if db.startswith("http") else None
        if r is not None and r.status_code == 200 and r.text.strip()[:1] == "{" and '"error"' not in r.text[:40]:
            self.add("firebase:database-open", "The Firebase database can be read by anybody", "critical", db + "/.json", "The list of top-level entries was returned to a visitor without a login. AEGIS did not read the content.", "All data in the database is public, and often also writable.",
                     "Replace the test rules (\".read\": true) with rules that check auth.uid, then review who has read the data.", ["CWE-306", "CWE-862"])

    async def fb_documents(self, host, prj):
        if not prj:
            return
        root = f"{host}/v1/projects/{quote(prj)}/databases/(default)/documents"
        r = await self.ask(root + ":listCollectionIds", "POST", json={"pageSize": 20})
        names = re.findall(r'"([\w-]{1,60})"', r.text.split("[", 1)[1]) if r is not None and r.status_code == 200 and "[" in r.text else []
        for n in list(dict.fromkeys(names + ["users", "orders", "messages", "settings"]))[:8]:
            d = await self.ask(f"{root}/{quote(n)}?pageSize=1")
            if d is not None and d.status_code == 200 and '"documents"' in d.text and '"fields"' in d.text:
                self.add("firebase:documents-open", "Firestore documents can be read by anybody", "critical", f"{root}/{n}", f"A document of the collection '{n}' was returned to a visitor without a login. Its content is not stored.", "Personal data and secrets in the database are public.",
                         "Replace 'allow read, write: if true' with rules that compare request.auth.uid with the owner.", ["CWE-306", "CWE-862"])
                return

    async def fb_files(self, host, bucket):
        r = await self.ask(f"{host}/v0/b/{quote(bucket)}/o?maxResults=1") if bucket else None
        if r is not None and r.status_code == 200 and re.search(r'"items"\s*:\s*\[\s*\{', r.text):
            self.add("firebase:files-open", "Files in Firebase Storage can be listed by anybody", "critical", f"{host}/v0/b/{bucket}/o", "The list of files was returned to a visitor without a login. No file was opened.", "Uploaded files are public, and often replaceable.", "Change the storage rules so that only the owner (request.auth.uid) can read and write a file, and limit size and type.", ["CWE-306", "CWE-862"])

    async def fb_settings(self, host, c, key):
        if not (key and c.get("app_id")):
            return
        prj = c.get("sender_id") or (str(c["app_id"]).split(":") + ["", ""])[1] or c.get("project")
        r = await self.ask(f"{host}/v1/projects/{prj}/namespaces/firebase:fetch?key={quote(key)}", "POST", json={"appId": c["app_id"], "appInstanceId": secrets.token_hex(8)})
        try:
            e = r.json().get("entries") or {} if r is not None and r.status_code == 200 else {}
        except (ValueError, AttributeError):
            e = {}
        leak = [k for k, v in e.items() if SECRET_NAME.search(k) or SECRET_VALUE.search(str(v)) or KEY.search(str(v))]
        if leak:
            self.add("firebase:settings-secrets", "The app's remote settings hand secrets to everybody", "critical", f"{host}/v1/projects/{prj}/namespaces/firebase:fetch", f"Fetched with the public key of the app, these entries look like secrets: {', '.join(leak[:6])}. The values are not stored.", "Anyone can use the leaked passwords and keys.",
                     "Remove the entries, replace the secrets, keep them on a server, and switch on App Check.", ["CWE-200", "CWE-522"], cat="secrets")

    async def fb_accounts(self, host, key):
        if not key:
            return
        call = lambda what, **b: self.ask(f"{host}/v1/accounts:{what}?key={quote(key)}", "POST", json=b)      # noqa: E731
        weak = []
        if self.disposable:
            for body, what in (({}, "anybody can create an account without a name"), ({"email": f"aegis-{secrets.token_hex(5)}@example.com", "password": "abc123"}, "the password 'abc123' is accepted for a new account")):
                r = await call("signUp", returnSecureToken=True, **body)
                try:
                    tok = r.json().get("idToken") if r is not None and r.status_code == 200 else ""
                except (ValueError, AttributeError):
                    tok = ""
                if tok:
                    weak.append(what)
                    await call("delete", idToken=tok)                      # AEGIS' own test account is removed again
        else:
            self.notes.append("Firebase sign-up not tested (writing tests needed)")
        me = next((a for a in (self.aud.auth_cfg.accounts if self.aud.auth_cfg else []) if "@" in a.username), None)
        if me:
            a, b = [await call("createAuthUri", identifier=x, continueUri="http://localhost") for x in (me.username, f"aegis-{secrets.token_hex(5)}@example.com")]
            if a is not None and b is not None and a.status_code == b.status_code == 200 and '"registered":true' in a.text.replace(" ", "") and '"registered":true' not in b.text.replace(" ", ""):
                weak.append("the service tells strangers which e-mail addresses have an account")
        if weak:
            self.add("firebase:accounts-weak", "Weak sign-up settings in Firebase Authentication", "high" if len(weak) > 1 else "medium", host + "/v1/accounts", "; ".join(weak).capitalize() + "." + (" AEGIS deleted its test accounts." if self.disposable else ""), "Rules that trust 'any signed-in user' protect nothing, and accounts are easier to break into.",
                     "Switch off anonymous sign-in if you do not need it, set a password policy, and switch on e-mail enumeration protection.", ["CWE-521", "CWE-204"], cat="session")

    async def fb_functions(self, root):
        res = self.aud.crawl_res
        urls = [u.split("?")[0] for u in (res.api_urls if res else []) if "/functions/" in u or root and u.startswith(root)] + [f["action_url"].split("?")[0] for f in self.posts(r"/functions/")]
        for u in list(dict.fromkeys(urls))[:6]:
            r = await self.ask(u, "POST", content="{", headers={"Content-Type": "application/json", "Origin": FOREIGN})
            if r is None:
                continue
            if r.status_code >= 500 and (SECRET_VALUE.search(r.text[:20_000]) or KEY.search(r.text[:20_000])):
                self.add(f"firebase:function-leak:{urlparse(u).path}", f"{urlparse(u).path}: an error message of this cloud function shows a password", "critical", u, "A half-finished JSON text was answered with program internals that contain an address with a password. It is not stored.", "Strangers can log in to the database or service named there.",
                         "Replace the password, and return a general error text; keep the details in the log.", ["CWE-209"], cat="secrets")
            if self.disposable:
                d = await self.ask(u, "POST", json={"data": {}})
                if d is not None and d.status_code == 200 and re.match(r'\s*\{\s*"result"', d.text):
                    self.add(f"firebase:function-open:{urlparse(u).path}", f"{urlparse(u).path}: this cloud function works without a login", "medium", u, "A call without a login was carried out and returned a result.", "Strangers can use the function.", "Check context.auth at the start of the function and refuse callers without a login.", ["CWE-306"], V.LIKELY.value)

    # ------------------------------------------------------------ proxy
    async def header_limit(self):
        if not self.disposable:
            return
        for f in self.posts(r"log-?in|sign-?in|auth|token|reset|otp")[:2]:
            body = {x["name"]: "aegis-wrong" for x in f["inputs"] if x["name"]} or {"username": "aegis", "password": "aegis-wrong"}
            codes = []
            for _ in range(25):
                r = await self.ask(f["action_url"], "POST", json=body)
                codes.append(r.status_code if r is not None else 0)
                if codes[-1] == 429:
                    break
            if codes[-1] != 429:
                continue
            for h in ("X-Forwarded-For", "X-Real-IP", "True-Client-IP", "CF-Connecting-IP"):
                free = [await self.ask(f["action_url"], "POST", json=body, headers={h: f"203.0.113.{i}"}) for i in (21, 22, 23)]
                still = await self.ask(f["action_url"], "POST", json=body)
                if all(x is not None and x.status_code != 429 for x in free) and still is not None and still.status_code == 429:
                    p = urlparse(f["action_url"]).path
                    self.add(f"ratelimit:header-reset:{p}", f"{p}: the limit on attempts can be reset with a header", "high", f["action_url"], f"After {len(codes)} attempts the server blocks (HTTP 429). With a made-up address in {h} it answers normally again; without the header it is still blocked.", "Passwords can be guessed without limit.",
                             "Count by the real connection address and by account name. Accept forwarding headers only from your own proxy.", ["CWE-307", "CWE-348"], cat="rate-limiting")
                    break

    async def header_templates(self):
        w = secrets.token_hex(4)
        for h in ("Referer", "User-Agent", "X-Forwarded-Host"):
            for expr, want in (('{{printf "%x" "' + w + '"}}', w.encode().hex()), ("{{" + f"'{w}'" + ".upper()+'z'}}", w.upper() + "z"), ("${{7919*7907}}", str(7919 * 7907)), ("{{7919*7907}}", str(7919 * 7907))):
                r = await self.ask(self.base + "/", headers={h: expr})
                if r is not None and want in r.text:
                    self.add(f"probe:ssti:header:{h.lower()}", f"The {h} header is carried out as a template (server-side template injection)", "critical", self.base + "/", f"AEGIS sent a harmless text conversion in the {h} header and the page showed its result.", "An attacker can read the server's secrets and often run commands.",
                             "Never run visitor input through a template engine; in Caddy remove the 'templates' directive from proxied content.", ["CWE-1336", "CWE-94"], cat="injection")
                    return

    async def filters(self):
        """A filter in front of the site is only a second line of defence, so its absence is a note, not a flaw. A filter that can be avoided is a flaw."""
        res = self.aud.crawl_res
        spot = next(((u, sorted(n)[0]) for u, n in (res.params if res else {}).items() if n and not crawler.UNSAFE_URL.search(u)), None)
        if not spot:
            return
        ask = lambda v: self.ask(f"{spot[0].split('?')[0]}?{spot[1]}={v}")      # noqa: E731
        plain = await ask("aegis")
        if plain is None or plain.status_code != 200:
            return
        tries = {"' OR 1=1--": "%27%20OR%201%3D1--", "<script>alert(1)</script>": "%3Cscript%3Ealert(1)%3C%2Fscript%3E", "../../etc/passwd": "..%2F..%2Fetc%2Fpasswd"}
        got = {k: await ask(v) for k, v in tries.items()}
        stopped = [k for k, r in got.items() if r is not None and r.status_code in (403, 406, 429, 501)]
        if not stopped:
            if all(r is not None and r.status_code == 200 for r in got.values()):
                self.add("waf:none-noticed", "No filter for typical attack texts was noticed in front of the site", "info", spot[0], "Three well-known attack texts passed as ordinary input.", "There is no second line of defence if a page has a flaw.", "Fix flaws in the pages first; a web application firewall in blocking mode can be added on top.", ["CWE-693"], cat="security-headers")
            return
        for k in stopped:
            for how, v in (("written twice in code (double encoding)", quote(quote(k, safe=""), safe="")), ("with mixed upper and lower case", quote(k.swapcase(), safe=""))):
                r = await ask(v)
                if r is not None and r.status_code == 200:
                    self.add("waf:bypass", "The filter in front of the site can be avoided", "medium", spot[0], f"A typical attack text is blocked, but the same text {how} passed.", "The filter gives a false feeling of safety.", "Let the filter decode and normalise input before it compares, and fix the pages behind it.", ["CWE-693"], V.LIKELY.value, cat="security-headers")
                    return

    async def two_names(self):
        host = urlparse(self.base).netloc
        head = [(":method", "GET"), (":scheme", urlparse(self.base).scheme), (":path", "/"), (":authority", host)]
        a = await wire.http2(self.aud, head)
        if a.get("status") != 200:
            return
        b = await wire.http2(self.aud, head + [("host", "aegis-other.example")])
        self.n += 2
        if b.get("status") == 200:
            self.add("h2:two-names", "Over HTTP/2 the server accepts a request that names two different sites", "low", self.base + "/", "One request named this site as ':authority' and another one as 'host'. It was answered normally instead of being refused.", "If a proxy decides by one name and the server by the other, access rules can be avoided. This matters only when a proxy stands in front.",
                     "Refuse requests whose ':authority' and 'host' differ with HTTP 400 (RFC 9113).", ["CWE-444"], V.NEEDS_MANUAL.value)

    # ------------------------------------------------------------ TLS
    async def old_tls(self):
        t = await wire.tls_flaws(self.aud)
        if not t:
            return
        self.n += 3
        if t["heartbleed"] > 20:
            self.add("tls:heartbleed", "The server leaks memory over TLS (Heartbleed, CVE-2014-0160)", "critical", self.base, f"A one-byte heartbeat that claimed 64 bytes was answered with {t['heartbleed']} bytes. They are not stored.", "Passwords, session cookies and the private key can be read out of the server's memory.", "Update OpenSSL to 1.0.1g or later, then replace the certificate, its key and all passwords.", ["CWE-125"], cat="tls")
            self.out[-1].cve = ["CVE-2014-0160"]
        if t["sslv2"]:
            self.add("tls:sslv2", "The server still speaks SSL 2 (DROWN, CVE-2016-0800)", "critical", self.base, "An SSL 2 greeting was answered with an SSL 2 server greeting.", "Recorded modern connections can be decrypted with the help of this old protocol.", "Switch off SSL 2 and SSL 3 on every server that uses this key.", ["CWE-326"], cat="tls")
            self.out[-1].cve = ["CVE-2016-0800"]
        if 0 < t["dh_bits"] < 2048:
            self.add("tls:weak-dh", f"Weak key exchange: Diffie-Hellman with only {t['dh_bits']} bits (Logjam)", "high" if t["dh_bits"] <= 1024 else "medium", self.base, f"The server offered a prime of {t['dh_bits']} bits.", "Well-equipped attackers can decrypt recorded traffic.", "Use ECDHE only, or create your own group of 2048 bits or more.", ["CWE-326"], cat="tls")

    # ------------------------------------------------------------ API description against reality
    async def described(self):
        spec, sp = None, ""
        for p in access.SPEC_PATHS:
            r = await self.ask(self.base + p)
            try:
                if r is not None and r.status_code == 200 and isinstance(r.json(), dict) and r.json().get("paths"):
                    spec, sp = r.json(), p
                    break
            except ValueError:
                continue
        if not spec:
            return
        problems = lint.openapi(spec)
        if problems:
            self.add("openapi:document", f"The API description shows {len(problems)} weak point(s)", "low", self.base + sp, "; ".join(f"{t}: {w}" for _, t, w in problems[:8]) + ".", "The description promises less protection than the API should have.", "Correct the points in the description and in the program: HTTPS addresses, a login for every operation, and limits for texts and lists.", ["CWE-1059"], V.LIKELY.value)
        diff = []
        for path, ops in list(spec["paths"].items())[:30]:
            for m in ("get", "post"):
                op = ops.get(m) if isinstance(ops, dict) else None
                if not isinstance(op, dict) or m == "post" and not self.disposable or crawler.UNSAFE_URL.search(path):
                    continue
                body = lint.example(spec, op) if m == "post" else None
                for value in ("1", "987654321") if "{" in path else ("",):
                    r = await self.ask(urljoin(self.base, re.sub(r"\{[^}]+\}", value, path)), m.upper(), **({"json": body} if body is not None else {}))
                    if r is not None and r.status_code not in (401, 403, 405, 429):
                        diff += [f"{m.upper()} {path}: {x}" for x in lint.answer(spec, op, r.status_code, r.headers.get("content-type", ""), r.text[:400_000])]
        diff = list(dict.fromkeys(diff))
        if diff:
            hot = any("password" in d or "write-only" in d for d in diff)
            self.add("openapi:answers-differ", f"The API answers differently from its own description ({len(diff)} place(s))", "medium" if hot else "low", self.base + sp, "; ".join(diff[:8]) + ".", "Fields nobody meant to publish can leak, and programs that trust the description break.", "Return only the described fields, or complete the description after checking that each field may be public.", ["CWE-213", "CWE-1059"])


async def grpc_only(aud) -> list[Finding]:
    """For a server that does not speak HTTP/1.1 at all: is it a gRPC service, does it list itself, and does it answer without a login?"""
    s = Services(aud)
    names: list[str] = []
    for v in ("v1", "v1alpha"):
        path = f"/grpc.reflection.{v}.ServerReflection/ServerReflectionInfo"
        r = await wire.grpc(aud, path, wire.text(7, ""))
        if not r:
            return []
        for m in wire.messages(r.get("data", b"")):
            for n, val in wire.fields(m):
                if n == 6:
                    names += [x.decode(errors="replace") for k, e in wire.fields(val) if k == 1 for j, x in wire.fields(e) if j == 1]
        if names:
            break
    mine = [n for n in names if not n.startswith("grpc.")]
    if not mine:
        return []
    s.add("grpc:reflection", "The gRPC service tells everybody what it offers (reflection is on)", "low", aud.base, f"Without a login the server listed: {', '.join(mine[:6])}.", "Attackers get the complete list of functions.", "Switch off server reflection in production.", ["CWE-200"])
    if urlparse(aud.base).scheme == "http":
        s.add("grpc:plaintext", "The gRPC service is not encrypted", "medium", aud.base, "The service answered over a connection without TLS.", "Everybody on the way can read and change the data.", "Use TLS for every gRPC connection.", ["CWE-319"], cat="tls")
    for svc in mine[:4]:
        r = await wire.grpc(aud, path, wire.text(4, svc))
        for m in wire.messages(r.get("data", b"")):
            for desc in [d for n, val in wire.fields(m) if n == 4 for k, d in wire.fields(val) if k == 1]:
                for sv in [x for k, x in wire.fields(desc) if k == 6]:
                    for meth in [dict(wire.fields(x)) for k, x in wire.fields(sv) if k == 2]:
                        name = meth.get(1, b"").decode(errors="replace")
                        if not re.match(r"(?i)(get|list|read|find|search|describe)", name) or meth.get(5) or meth.get(6):
                            continue                                          # only functions whose name says that they read, and no streams
                        a = await wire.grpc(aud, f"/{svc}/{name}", b"")
                        if wire.messages(a.get("data", b"")):
                            s.add(f"grpc:open:{svc}.{name}", f"gRPC function {name} works without a login", "high", aud.base, f"An empty question to {svc}/{name} without any login was answered with data. The data is not stored.", "Strangers can use the function.", "Check the login in an interceptor that covers every function.", ["CWE-306"])
    return s.out


async def run(aud) -> tuple[list[Finding], str]:
    aud.g.require_profile("advanced")
    s = Services(aud)
    for name, fn in (("WebSocket", s.sockets), ("AI model", s.models), ("MCP", s.tools), ("login provider", s.provider), ("webhooks", s.webhooks), ("Firebase", s.firebase), ("header templates", s.header_templates), ("filters", s.filters), ("HTTP/2 names", s.two_names), ("old TLS flaws", s.old_tls),
                     ("API description", s.described), ("limits", s.header_limit)):
        try:
            await fn()
        except Exception as x:  # noqa: BLE001 - shown to the reader
            s.notes.append(f"{name}: FAILED ({type(x).__name__}: {str(x)[:80]}), not assessed")
    return s.out, "; ".join([f"{s.n} requests"] + s.notes)
