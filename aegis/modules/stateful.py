"""Tests that need more than one request, or more than one person, to show a flaw.

  1. store and look again   - submit marked text in every form, then open the pages every identity can see: does it come back as live HTML (stored XSS), or does a
                              stored quote break a page that worked before (second-order SQL injection)?
  2. whose record is it     - a record AEGIS itself created as account A is opened as account B and as a visitor (BOLA with known ownership, no manifest needed)
  3. ask for someone else   - a parameter that names a person (user=alice) is changed to the other test account
  4. admin functions        - admin-style addresses that a privileged test account can use are tried with the ordinary account
  5. protected fields       - an update that also carries `role`, `verified`... : does the server keep it? (mass assignment)
  6. true / false questions - two harmless SQL conditions, one true and one false, that change the page only if the database evaluates them (blind SQL injection)
  7. uploads                - XML and SVG files with a harmless marker
  8. object decoders        - YAML / jsonpickle / pickle input that makes the server wait three seconds (unsafe deserialisation)

Everything that writes needs the write-test approval AND a manifest that says the target is disposable: test records are left behind, so this is for throw-away copies only.
What cannot be proved safely is reported as `inconclusive:*` with verification `needs_manual`: never as found, never as clean."""
from __future__ import annotations

import base64
import json
import re
import secrets
import time
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from ..models import Finding, Verification as V
from ..scope import ScopeError
from . import access, auth, crawler
from .probes import SQL_ERR

CONF, LIKELY, MANUAL = V.CONFIRMED.value, V.LIKELY.value, V.NEEDS_MANUAL.value
BUDGET = 1100
LDAP_ERR = re.compile(r"(?i)bad search filter|invalid (ldap )?(search )?filter|ldapexception|javax\.naming\.|ldap_search\(\)|unbalanced parenthes[ei]s.{0,40}filter")
XPATH_ERR = re.compile(r"(?i)xpath(exception| error| syntax|evalerror)|invalid (xpath )?predicate|simplexmlelement::xpath|domxpath::|unfinished literal|lxml\.etree")
TEXTY = ("text", "search", "textarea", "input", "", "email", "url", "tel")
PRIV_NAME = re.compile(r"(?i)(^|[^a-z])(admin|administrator|root|superuser|manager|staff)|admin$")
PERSON_PARAM = re.compile(r"(?i)^(user|username|user_?name|owner|account|login|email|member|customer|student|author|uid|user_?id)$")
PROTECTED = re.compile(r"(?i)^(role|roles|is_?admin|admin|is_?staff|staff|is_?superuser|verified|is_?verified|approved|permissions?|privileges?|balance|credits?|plan|tier|status)$")
SKIP_FIELD = re.compile(r"(?i)csrf|token|captcha|^_")
ADDRESSISH = re.compile(r"(?i)mail")


def _name_of(sessions: dict, label: str) -> str:
    return sessions[label].account.username or label


def privileged(aud, label: str, username: str) -> bool:
    man = (aud.auth_cfg.manifest or {}) if aud.auth_cfg else {}
    return label in man.get("privileged", []) or bool(PRIV_NAME.search(label) or PRIV_NAME.search(username or ""))


class Stateful:
    def __init__(self, aud, sources):
        self.people: dict = {}                                         # form -> the accounts that were shown it
        self.aud = aud
        self.sources = sources                                    # [(label, client, CrawlResult)], anonymous included
        self.sessions = {k: v[0] for k, v in aud._auth.items()}
        self.out: list[Finding] = []
        self.n = 0
        self.notes: list[str] = []
        self.rules: set = set()

    # ---------------------------------------------------------------- plumbing
    async def req(self, client, url, method="GET", **kw):
        self.n += 1
        if self.n > BUDGET:
            raise ScopeError(f"request budget of {BUDGET} reached")
        try:
            return await self.aud.get(url, method=method, client=client, **kw)
        except ScopeError:
            return None

    def add(self, rule, title, sev, url, ev, impact, fix, cwe, ver=LIKELY, conf="medium", cat="injection"):
        if rule in self.rules:
            return
        self.rules.add(rule)
        self.out.append(Finding(title=title, category=cat, severity=sev, asset=self.aud.host, source="aegis-stateful", url=url, rule_id=rule, confidence=conf,
                                verification=ver, cwe=cwe, evidence=ev, impact=impact, remediation=fix))

    def forms(self):
        """Each POST form once, with every identity that was shown it. A form that only a signed-in user sees is sent as that user."""
        seen: dict = {}
        for label, cl, res in self.sources:
            for f in res.forms:
                if f["method"] != "post" or any(x["type"] == "password" for x in f["inputs"]) or crawler.UNSAFE_URL.search(f["action_url"]):
                    continue
                key = (f["action_url"].split("?")[0], tuple(sorted(x["name"] for x in f["inputs"])))
                seen.setdefault(key, (f, []))[1].append((label, cl))
        out = []
        for f, who in seen.values():
            who.sort(key=lambda w: (w[0] == "anonymous", privileged(self.aud, w[0].replace("logged in as ", ""), "")))
            out.append((f, *who[0]))
            self.people[id(f)] = [w for w in who if w[0] != "anonymous"][:3] or who[:1]
        return out[:16]

    async def submit(self, client, f, values: dict, plain: str, files=None):
        """Send the whole form like a browser: fresh hidden fields, its button, harmless filler in the fields that are not under test."""
        form = f
        if f.get("page"):
            pg = await self.req(client, f["page"])
            if pg is not None and "html" in pg.headers.get("content-type", ""):
                for f2 in crawler.parse_html(pg.text[:600_000]).forms:
                    if f2["method"] == "post" and urljoin(f["page"], f2["action"] or f["page"]).split("?")[0] == f["action_url"].split("?")[0] and {x["name"] for x in f2["inputs"]} == {x["name"] for x in f["inputs"]}:
                        form = f2
                        break
        data = {}
        for x in form["inputs"]:
            n, t = x["name"], x["type"]
            if not n or t in ("file", "reset", "image", "radio"):
                continue
            if t in ("submit", "button"):
                if x.get("value"):
                    data.setdefault(n, x["value"])
            elif t in TEXTY and not SKIP_FIELD.search(n) and not x.get("value"):
                data[n] = f"{plain}@bench.test" if t == "email" or ADDRESSISH.search(n) else plain
            else:
                data[n] = x.get("value") or "1"
        data.update(values)
        r = await self.req(client, f["action_url"], "POST", data=data, **({"files": files} if files else {}))
        if r is not None and r.status_code in (400, 415, 422) and f.get("id") == "seed" and not files:
            r = await self.req(client, f["action_url"], "POST", json=data)
        return r

    def views(self, plain: str) -> list[tuple]:
        """(label, client, url): pages each identity can look at. Addresses with a blank such as /products/<name>/reviews are filled with the text AEGIS just submitted."""
        out, seen = [], set()
        for label, cl, res in self.sources:
            urls = [u for u, i in res.pages.items() if i.get("status") == 200] + sorted(res.api_urls)
            urls += [t.replace("{}", plain) for t in getattr(res, "path_templates", ())]
            k = 0
            for u in urls:
                shape = access._pattern(u)
                if (label, shape) in seen or crawler.UNSAFE_URL.search(u) or crawler.STATIC_EXT.search(u):
                    continue
                seen.add((label, shape))
                out.append((label, cl, u))
                k += 1
                if k >= 25:
                    break
        return out

    # ---------------------------------------------------------------- 1 + 2: store, then look
    async def store_and_look(self):
        plain = "aeg" + secrets.token_hex(3)
        forms = self.forms()
        if not forms:
            return
        before = {}
        for label, _, u in self.views(plain):
            res = next(r for lb, _, r in self.sources if lb == label)
            before[(label, u)] = bool(SQL_ERR.search(res.texts.get(u, "")))
        lost = 0
        sent: dict = {}                                            # marker -> (form url, field, who, kind)
        extra: list[tuple] = []                                    # pages the answers point to
        for f, label, cl in forms:
            key = f["action_url"].split("?")[0]
            fields = [x["name"] for x in f["inputs"] if x["type"] in TEXTY and x["name"] and not SKIP_FIELD.search(x["name"])][:4]
            for kind in ("html", "quote"):
                for fld in fields:
                    mk = "aeg" + secrets.token_hex(4)
                    val = f'{mk}<i data-aegis="{mk}">x</i>' if kind == "html" else f"{mk}'"
                    if ADDRESSISH.search(fld):
                        val = f'"{val}"@bench.test' if kind == "html" else f"{mk}'@bench.test"
                    r = await self.submit(cl, f, {fld: val}, plain)
                    if kind == "html" and (r is None or r.status_code >= 500):      # one hiccup of a busy server must not hide a finding
                        r = await self.submit(cl, f, {fld: val}, plain)
                    if r is None or r.status_code >= 500:
                        lost += 1
                        continue
                    sent[mk] = (key, fld, label, kind)
                    for u in [str(r.url)] + [urljoin(key, h) for h in crawler.parse_html(r.text[:200_000]).links[:15] if "html" in r.headers.get("content-type", "")]:
                        if urlparse(u).hostname == urlparse(self.aud.base).hostname and u.split("#")[0] != key and len(extra) < 25 and not crawler.UNSAFE_URL.search(u):
                            extra.append((label, cl, u.split("#")[0]))
        looked, seen_by = 0, {}
        todo = list(dict.fromkeys(self.views(plain) + extra))
        own = {f["action_url"].split("?")[0] for f, _, _ in forms} | {(f.get("page") or "").split("#")[0] for f, _, _ in forms} | {u for _, _, u in extra}
        again = sorted(todo, key=lambda t: t[2] not in own)[:10] * 6           # a site often runs as several copies and only one of them may hold the record: the likeliest pages are asked again until it shows
        shown: set = set()
        for i, (label, cl, u) in enumerate(todo + todo[:30] + again):
            if i >= len(todo) + len(todo[:30]) and all(mk in shown for mk, s in sent.items() if s[3] == "html"):
                break
            r = await self.req(cl, u)
            if r is None:
                continue
            looked += 1
            txt, path = r.text[:800_000], urlparse(u).path
            html = "html" in r.headers.get("content-type", "")
            for mk, (key, fld, who, kind) in sent.items():
                if mk not in txt:
                    continue
                shown.add(mk)
                seen_by.setdefault(u, {})[label] = who
                if kind == "html" and html and f'data-aegis="{mk}"' in txt:
                    self.add(f"probe:stored:{urlparse(key).path}:{fld}", f"Text saved through '{fld}' is shown to others as live HTML (stored XSS)", "high", key,
                             f"AEGIS submitted a harmless HTML tag in '{fld}' ({who}). The page {path}, opened as {label}, contained it as a real tag, not as text.",
                             "Every person who opens that page, administrators included, would run an attacker's script.",
                             "Encode stored text when it is shown (auto-escaping templates), never mark user text as safe, and add a strict Content-Security-Policy.", ["CWE-79"], CONF, "high")
            m = SQL_ERR.search(txt)
            if m and not before.get((label, u)):
                near = [mk for mk, s in sent.items() if s[3] == "quote" and mk in txt]
                key, fld, who, _ = sent[near[0]] if near else ("", "", "", "")
                if near:
                    self.add(f"probe:sqli:second-order:{urlparse(key).path}:{fld}", f"Text saved through '{fld}' later breaks a database query on {path} (second-order SQL injection)", "high", key,
                             f"A single quote saved in '{fld}' ({who}) was accepted. The page {path}, which showed no error before, then printed a database error ({m.group(0)[:50]}) next to AEGIS' marker. Page opened as {label}.",
                             "Saved text is later pasted into a database command: attackers can read or change the database although the form itself looks safe.",
                             "Use parameterised queries everywhere, also for values that come out of your own database.", ["CWE-89"], CONF, "high")
        self.notes.append(f"{len(sent)} marked submissions through {len(forms)} forms ({lost} not accepted), {looked} pages looked at afterwards")
        await self.ownership(seen_by)

    async def ownership(self, seen_by: dict):
        """Pages with a record id that show a record AEGIS created as account A: open them as B and as a visitor."""
        n = 0
        for u, by in seen_by.items():
            owners = {w for w in by.values() if w != "anonymous"}
            if len(owners) != 1 or not access._slots(u) or not access.SENSITIVE.search(urlparse(u).path) or n >= 8:
                continue
            owner = owners.pop()
            mine = next((c for lb, c, _ in self.sources if lb == owner), None)
            ref = await self.req(mine, u) if mine else None
            if ref is None or not access._body_ok(ref):
                continue
            n += 1
            for label, cl, _ in self.sources:
                who = label.replace("logged in as ", "")
                if label == owner or (label != "anonymous" and privileged(self.aud, who, _name_of(self.sessions, who) if who in self.sessions else "")):
                    continue
                r = await self.req(cl, u)
                if r is not None and access._body_ok(r) and "aeg" in r.text and auth._similar(r.text, ref.text):
                    p = access._pattern(urlparse(u).path)
                    self.add(f"access:bola-created:{p}:{who}", f"A record created by one account can be opened by {'any visitor' if label == 'anonymous' else 'another account'}: {p}", "high", u,
                             f"AEGIS created this record as {owner}. The same address opened as {label} returned the same record (HTTP {r.status_code}, {len(r.content)} bytes).",
                             "People can read each other's records by changing the number in the address.",
                             "For every request, check on the server that the signed-in user owns that record or may see it. If these records are meant to be public, mark this as accepted.", ["CWE-639", "CWE-862"], cat="access-control")

    # ---------------------------------------------------------------- 3 + 4: identities
    async def identities(self):
        people = {lb: _name_of(self.sessions, lb) for lb in self.sessions}
        ordinary = [lb for lb in people if not privileged(self.aud, lb, people[lb])]
        for a in ordinary:
            cl, res = self.aud._auth[a][0].client, self.aud._auth[a][1]
            others = [people[b] for b in people if b != a]
            if not others:
                continue
            for base, names in self._person_params(res):
                for nm in names:
                    url = lambda v: base + "?" + urlencode({nm: v})      # noqa: B023, E731
                    own, oth, ghost = [await self.req(cl, url(v)) for v in (people[a], others[0], "aegis-nobody-" + secrets.token_hex(3))]
                    if not (access._body_ok(own) and access._body_ok(oth)) or oth.text == own.text or (ghost is not None and ghost.text == oth.text):
                        continue
                    strip = lambda r, v: r.text.replace(v, "")            # noqa: E731
                    if ghost is not None and strip(ghost, "aegis-nobody") and auth._similar(ghost.text, oth.text) and abs(len(strip(ghost, "")) - len(oth.text)) <= 24:
                        continue                                           # only the name is echoed: no record behind it
                    p = urlparse(base).path
                    self.add(f"access:bola-param:{p}:{nm}", f"{p}: changing '{nm}' to another account shows that account's data", "high", url(others[0]),
                             f"Signed in as '{a}', {p}?{nm}=<own name>, <other test account> and <name that does not exist> gave three different answers ({len(own.content)}, {len(oth.content)} and {len(ghost.content) if ghost is not None else 0} bytes). The other account's answer was handed over.",
                             "Any signed-in user can read other people's records by typing their name.",
                             "Take the identity from the session, never from the address. If a parameter is needed (for staff), check the caller's role first.", ["CWE-639"], cat="access-control")
            await self._named(a, cl, res, people)
            await self._bulk(a, cl, res, people)
        await self._functions(people, ordinary)

    async def _named(self, who, cl, res, people):
        """Walk a few record numbers: a private record that names another test account, and not the one signed in, belongs to somebody else."""
        says = lambda n, t: re.search(rf"(?i)(?<![\w@.]){re.escape(n)}(?![\w])", t)      # noqa: E731
        others = [n for lb, n in people.items() if lb != who and len(n) >= 3]
        pats: dict = {}
        for u in access._candidate_urls(res):
            for sl in access._slots(u)[:1]:
                pats.setdefault(access._pattern(u), (u, sl))
        for pat, (u, sl) in list(pats.items())[:8]:
            for i in range(1, 6):
                v = access._with_id(u, sl, str(i))
                r = await self.req(cl, v)
                if not access._body_ok(r) or says(people[who], r.text) or not any(says(n, r.text) for n in others):
                    continue
                async with auth._new_client(verify=not self.aud.auth_cfg.allow_invalid_tls) as anon:
                    rn = await self.req(anon, v)
                if access._body_ok(rn) and auth._similar(rn.text, r.text):
                    break                                             # public page: people's names on it are normal
                p = urlparse(pat).path
                self.add(f"access:bola-named:{p}", f"{p}: an ordinary account can open a record that belongs to another account", "high", v,
                         f"Signed in as '{who}', record number {i} was returned. It names another test account and not '{who}'; a visitor without login was refused. The record is not stored.",
                         "Any signed-in user can read other people's records by counting through the numbers.",
                         "On every request, check on the server that the signed-in user owns that record or has a role that may see it.", ["CWE-639"], cat="access-control")
                break

    def _person_params(self, res):
        out: dict = {}
        for u in list(res.pages) + sorted(res.api_urls) + list(res.params):
            b = u.split("?")[0]
            names = {k for k, _ in parse_qsl(urlparse(u).query)} | set(res.params.get(b, ()))
            hit = {n for n in names if PERSON_PARAM.match(n)}
            if not names and access.SENSITIVE.search(urlparse(b).path) and u in res.api_urls:
                hit = {"user", "username"}                            # an endpoint about private things that takes no known parameter: try the two usual names
            if hit and not crawler.UNSAFE_URL.search(b):
                out.setdefault(b, set()).update(hit)
        return list(out.items())[:12]

    async def _bulk(self, who, cl, res, people):
        """An ordinary account receives a table or export with rows of the other test accounts."""
        others = [n for lb, n in people.items() if lb != who and len(n) >= 3]
        for u in [x for x in sorted(res.api_urls) + list(res.pages) if access.SENSITIVE.search(urlparse(x).path) or re.search(r"(?i)export|billing|\.csv$", urlparse(x).path)][:15]:
            if crawler.UNSAFE_URL.search(u):
                continue
            r = await self.req(cl, u)
            if not access._body_ok(r):
                continue
            kind = r.headers.get("content-type", "").lower()
            if not ("csv" in kind or "json" in kind):
                continue                                              # an ordinary page may well mention other people (authors, chat): only data exports count
            named = [n for n in others if re.search(rf"(?i)(?<![\w]){re.escape(n)}(?![\w])", r.text[:300_000])]
            if named:
                p = urlparse(u).path
                self.add(f"access:bfla:bulk:{p}", f"{p} gives an ordinary account a data export with other people's rows", "high", u,
                         f"Signed in as '{who}', {p} returned a {'CSV' if 'csv' in kind else 'JSON'} data set ({len(r.content)} bytes) that contains rows naming {len(named)} other test account(s). The rows are not stored.",
                         "Any signed-in user can download everybody's records.", "Require the staff/admin role for exports on the server, and filter rows by owner for everyone else.", ["CWE-285", "CWE-639"], cat="access-control")

    async def _functions(self, people, ordinary):
        priv = [lb for lb in people if lb not in ordinary]
        if not priv or not ordinary:
            return
        a, b = priv[0], ordinary[0]
        pa, pb = self.aud._auth[a], self.aud._auth[b]
        cands = [u for u in list(pa[1].pages) + sorted(pa[1].api_urls) if access.ADMINISH.search(urlparse(u).path) and not crawler.UNSAFE_URL.search(u)]
        for u in list(dict.fromkeys(cands))[:20]:
            ra, rb = await self.req(pa[0].client, u), await self.req(pb[0].client, u)
            if not (access._body_ok(ra) and access._body_ok(rb)) or not auth._similar(ra.text, rb.text):
                continue
            async with auth._new_client(verify=not self.aud.auth_cfg.allow_invalid_tls) as anon:
                rn = await self.req(anon, u)
            if access._body_ok(rn) and auth._similar(rn.text, ra.text):
                continue                                              # public anyway: reported by the no-login checks
            p = urlparse(u).path
            self.add(f"access:bfla:{p}", f"Admin function {p} also works for an ordinary account", "high", u,
                     f"'{a}' (privileged) and '{b}' (ordinary) received the same answer from {p}; a visitor without login was refused.",
                     "Ordinary users can use functions meant for administrators.", "Check the role on the server in every admin endpoint, not only when drawing the menu.", ["CWE-285"], cat="access-control")

    # ---------------------------------------------------------------- 5: protected fields
    async def protected_fields(self):
        done = set()
        for label, cl, res in self.sources:
            tgt = [(f["action_url"], {x["name"]: "aeg" + secrets.token_hex(3) for x in f["inputs"] if x["name"] and not PROTECTED.match(x["name"])}) for f in res.forms if f["method"] == "post" and f.get("id") == "seed"]
            tgt += [(u, {}) for u in sorted(res.post_endpoints)]
            tgt += await self._spec_writes(cl)
            for url, body in tgt[:12]:
                if url in done or re.search(r"(?i)login|signin|logout|delete|reset", url):
                    continue
                r0 = await self.req(cl, url, "POST", json=body)
                j0 = self._obj(r0)
                prot = {k: v for k, v in (j0 or {}).items() if PROTECTED.match(k) and isinstance(v, (str, bool, int))}
                if not prot:
                    continue
                done.add(url)
                fld, old = next(iter(prot.items()))
                new = (not old) if isinstance(old, bool) else (old + 1) if isinstance(old, int) else "aegis-test-role"
                j1 = self._obj(await self.req(cl, url, "POST", json={**body, fld: new}))
                if j1 and j1.get(fld) == new:
                    self.add(f"access:mass-assignment:{urlparse(url).path}:{fld}", f"{urlparse(url).path} lets the caller set the protected field '{fld}' (mass assignment)", "high", url,
                             f"The normal answer contains '{fld}' although the request did not send it. The same request with '{fld}' set to a harmless test value came back with that value ({label}).",
                             "Users can give themselves a role or status that only staff should set.", "Accept only a fixed list of fields; ignore or refuse everything else.", ["CWE-915"], CONF, "high", cat="access-control")
                    await self.req(cl, url, "POST", json={**body, fld: old})             # put the old value back

    @staticmethod
    def _obj(r):
        try:
            j = r.json() if r is not None and r.status_code < 300 else None
        except ValueError:
            return None
        for k in ("data", "user", "profile"):
            if isinstance(j, dict) and isinstance(j.get(k), dict):
                j = {**j, **j[k]}
        return j if isinstance(j, dict) else None

    async def _spec_writes(self, cl):
        """POST operations in the site's own OpenAPI file, with a body built from the declared fields."""
        out = []
        r = await self.req(cl, self.aud.base + "/openapi.json")
        try:
            spec = r.json() if r is not None and r.status_code == 200 else {}
        except ValueError:
            return out
        for pth, ops in (spec.get("paths") or {}).items() if isinstance(spec, dict) else ():
            op = ops.get("post") if isinstance(ops, dict) else None
            if not isinstance(op, dict) or "{" in pth or crawler.UNSAFE_URL.search(pth):
                continue
            sch = ((op.get("requestBody") or {}).get("content") or {}).get("application/json", {}).get("schema", {})
            ref = str(sch.get("$ref", ""))
            if ref.startswith("#/"):
                node = spec
                for part in ref[2:].split("/"):
                    node = (node or {}).get(part) if isinstance(node, dict) else None
                sch = node or {}
            body = {}
            for k, p in (sch.get("properties") or {}).items():
                if not isinstance(p, dict) or p.get("readOnly") or PROTECTED.match(k):
                    continue
                t = p.get("type")
                body[k] = 1 if t in ("integer", "number") else False if t == "boolean" else [] if t == "array" else {} if t == "object" else f"aeg{secrets.token_hex(3)}" + ("@bench.test" if ADDRESSISH.search(k) else "")
            out.append((self.aud.base + pth, body))
        return out

    # ---------------------------------------------------------------- 6: true / false questions (GET, read-only)
    async def boolean_sqli(self):
        from . import probes
        done, n = set(), 0
        for label, cl, res in self.sources:
            for url, name in probes.targets(res, 30):
                p = urlparse(url).path
                if (p, name) in done or probes.URL_PARAM.search(name) or re.fullmatch(r"(?i)(submit|login|btn|button|token|user_token|page|lang)", name) or n >= 25:
                    continue
                done.add((p, name))
                if any(f.rule_id.startswith(("probe:sqli:" + p + ":" + name,)) for f in self.aud.findings):
                    continue
                n += 1
                orig = dict(parse_qsl(urlparse(url).query, keep_blank_values=True)).get(name) or "1"
                if await self._bool(cl, url, name, orig):
                    self.add(f"probe:sqli:{p}:{name}", f"Parameter '{name}' is evaluated by the database (blind SQL injection)", "high", url.split("?")[0],
                             f"Two pairs of conditions were added to '{name}' ({label}): with a true one the page stayed the same, with a false one it changed, both times. No data was read.",
                             "Attackers can read the database one yes/no question at a time although the page shows no error.",
                             "Use parameterised queries / prepared statements for every database call.", ["CWE-89"], LIKELY, "medium")
        self.notes.append(f"{n} parameters asked true/false questions")

    async def directory(self):
        """LDAP and XPath: a lone bracket or quote makes the directory or XML search complain. Harmless, read-only."""
        from . import probes
        done = set()
        for label, cl, res in self.sources:
            for url, name in probes.targets(res, 20):
                p = urlparse(url).path
                if (p, name) in done:
                    continue
                done.add((p, name))
                for rx, kind, val, cwe in ((LDAP_ERR, "ldap", "aeg)(", "CWE-90"), (XPATH_ERR, "xpath", "aeg'\"", "CWE-643")):
                    r = await self.req(cl, probes._with(url, name, val))
                    if r is None or not rx.search(r.text[:200_000]):
                        continue
                    r0 = await self.req(cl, probes._with(url, name, "aeg"))
                    if r0 is not None and not rx.search(r0.text[:200_000]):
                        self.add(f"probe:{kind}:{p}:{name}", f"Parameter '{name}' reaches {'a directory (LDAP)' if kind == 'ldap' else 'an XML (XPath)'} search unfiltered", "high", url.split("?")[0],
                                 f"With an extra bracket or quote in '{name}' the page printed a search error; with plain text it did not.", "Attackers can change the search, for example to log in as somebody else or list all people.",
                                 "Escape special characters with the library's own function and never show search errors.", [cwe], CONF, "high")

    async def _bool(self, cl, url, name, orig) -> bool:
        from .probes import _with

        async def body(v):
            r = await self.req(cl, _with(url, name, v))
            return None if r is None else (r.status_code, re.sub(r"\s+", " ", re.sub(r"[\w+/=-]{24,}", "", r.text[:200_000].replace(v, "").replace(_esc(v), ""))))
        b1, b2 = await body(orig), await body(orig)
        if b1 is None or b1 != b2 or b1[0] >= 400:
            return False                                              # the page changes by itself: a comparison would prove nothing
        q = secrets.randbelow(80) + 10
        for t, f in ((f"{orig}' AND '{q}'='{q}", f"{orig}' AND '{q}'='{q + 1}"), (f"{orig} AND {q}={q}", f"{orig} AND {q}={q + 1}"), (f"{orig}%' AND '{q}%'='{q}", f"{orig}%' AND '{q + 1}%'='{q}")):
            if await body(t) == b1 and await body(f) != b1:
                t2, f2 = t.replace(str(q), str(q + 7)), f.replace(str(q + 1), str(q + 9))
                junk = await body(orig + " AEGIS" + secrets.token_hex(2))
                if await body(t2) == b1 and await body(f2) != b1 and junk != b1:       # `junk == b1` would mean the extra text is simply ignored
                    return True
        return False

    # ---------------------------------------------------------------- 7: uploads
    async def uploads(self):
        for f, label, cl in self.forms():
            files = [x["name"].rstrip("/") for x in f["inputs"] if x["type"] == "file" and x["name"]]
            if not files:
                continue
            key, path = f["action_url"].split("?")[0], urlparse(f["action_url"]).path
            fld = files[0]
            tag = "AEGIS" + secrets.token_hex(3)
            inner = "".join(f"<{t}>&x;</{t}>" for t in ("name", "title", "description", "a", "email"))
            r = await self.submit(cl, f, {}, "aeg" + secrets.token_hex(2), {fld: ("aegis.xml", f'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "{tag}">]><r>{inner}<item>{inner}</item></r>'.encode(), "application/xml")})
            page = await self.req(cl, f.get("page") or key)
            for shown in (r, page):
                if shown is not None and tag in shown.text[:400_000] and "&x;" not in shown.text and "<!ENTITY" not in shown.text and "&lt;!ENTITY" not in shown.text:
                    self.add(f"probe:xxe:{path}:{fld}", f"An uploaded XML file is read with entity expansion (XXE) at {path}", "high", key,
                             f"AEGIS uploaded an XML file with a harmless internal entity in '{fld}' ({label}); the site showed the expanded text.",
                             "A crafted file can make the server read its own files or call internal addresses.", "Switch off DTDs and external entities in the XML parser.", ["CWE-611"])
                    break
            for label, cl in self.people.get(id(f), [(label, cl)]):       # some accounts are shown a form that only works for others
                if await self._svg(f, label, cl, fld, key, path):
                    break
            if re.search(r"(?i)archive|zip|tar|extract|backup|bundle", path + fld):
                self.add(f"inconclusive:archive:{path}", f"{path} unpacks archives: file names inside them could not be tested safely", "info", key,
                         "The form accepts an archive. Proving that '../' names or links escape the folder would mean writing a file on the server, which AEGIS does not do.",
                         "If names are not checked, a crafted archive overwrites files outside the target folder.", "By hand, on a throw-away copy: unpack an archive with a '../' entry. In code, refuse absolute paths, '..' and links (Python: tarfile filter='data').", ["CWE-22"], MANUAL, "low")

    async def _svg(self, f, label, cl, fld, key, path) -> bool:
        for head in ('<?xml version="1.0" encoding="UTF-8"?>\n', ""):    # some servers only recognise the picture type with, some only without the first line
            mk = "aeg" + secrets.token_hex(4)
            svg = head + f'<svg xmlns="http://www.w3.org/2000/svg" width="9" height="9"><script>/*{mk}*/</script></svg>'
            r = await self.submit(cl, f, {}, "aeg" + secrets.token_hex(2), {fld: ("aegis.svg", svg.encode(), "image/svg+xml")})
            page = await self.req(cl, f.get("page") or key)
            links = {urljoin(key, m) for shown in (r, page) if shown is not None for m in re.findall(r"[\"'(]([^\"'()\s<>]+\.svg)\b", shown.text[:400_000].replace("\\/", "/"))}
            for u in sorted(links, reverse=True)[:6]:
                if urlparse(u).hostname != urlparse(self.aud.base).hostname:
                    continue
                g = await self.req(cl, u)
                if g is not None and mk in g.text and "svg" in g.headers.get("content-type", "") and "attachment" not in g.headers.get("content-disposition", "") and "script-src" not in g.headers.get("content-security-policy", ""):
                    self.add(f"probe:stored:svg:{path}:{fld}", f"Uploaded SVG pictures keep their scripts (stored XSS) at {path}", "high", u,
                             f"AEGIS uploaded a small SVG containing an empty script with its own marker ({label}); the site serves it back unchanged as a picture that browsers run.",
                             "Someone who opens the picture's address runs the attacker's script inside your site.", "Convert uploads to PNG/JPEG or clean SVGs, and serve uploads from a separate domain or as downloads.", ["CWE-79", "CWE-434"], CONF, "high")
                    return True
        return False

    # ---------------------------------------------------------------- 8: object decoders
    async def decoders(self):
        """The same document asks the server to wait 3 seconds or 0 seconds. Only an unsafe decoder obeys. Nothing else is run."""
        import pickle  # nosec B403 - only writes a pickle of time.sleep(n); AEGIS never loads one

        class Wait:
            def __init__(self, n):
                self.n = n

            def __reduce__(self):
                return time.sleep, (self.n,)
        pk = lambda n: base64.b64encode(pickle.dumps(Wait(n), 2)).decode()       # noqa: E731
        docs = [("YAML", "application/x-yaml", lambda n: f"!!python/object/apply:time.sleep [{n}]"),
                ("jsonpickle", "application/json", lambda n: json.dumps({"py/reduce": [{"py/function": "time.sleep"}, {"py/tuple": [n]}]}))]
        done = set()

        async def timed(client, url, **kw):
            t0 = time.monotonic()
            r = await self.req(client, url, "POST", **kw)
            return time.monotonic() - t0, r

        async def obeys(send):
            fast, r = await send(0)
            if r is None or fast > 1.5:
                return False
            if (await send(3))[0] - fast < 2.4:
                return False
            return (await send(0))[0] < 1.5 and (await send(3))[0] >= 2.4
        for label, cl, res in self.sources:
            ends = sorted(res.post_endpoints)
            for url in ends[:10]:
                if url in done:
                    continue
                for fmt, ct, doc in docs:
                    async def send(n, _d=doc, _c=ct, _u=url):
                        return await timed(cl, _u, content=_d(n), headers={"Content-Type": _c})     # noqa: B023
                    if await obeys(send):
                        done.add(url)
                        self._deser(url, fmt, "the request body", label)
                        break
            for f in res.forms:
                if f["method"] != "post" or f.get("id") != "seed":
                    continue
                for x in f["inputs"]:
                    async def send(n, _u=f["action_url"], _x=x["name"]):
                        return await timed(cl, _u, data={_x: pk(n)})                                 # noqa: B023
                    if (f["action_url"], x["name"]) not in done and await obeys(send):
                        done.add((f["action_url"], x["name"]))
                        self._deser(f["action_url"], "Python pickle", f"field '{x['name']}'", label)
            for url, names in getattr(res, "cookie_seeds", {}).items():
                for nm in names:
                    async def send(n, _u=url, _n=nm):
                        t0 = time.monotonic()
                        r = await self.req(cl, _u, headers={"Cookie": f"{_n}={pk(n)}"})              # noqa: B023
                        return time.monotonic() - t0, r
                    if (url, nm) not in done and await obeys(send):
                        done.add((url, nm))
                        self._deser(url, "Python pickle", f"cookie '{nm}'", label)
        for lb, s in self.sessions.items():
            for c in s.client.cookies.jar:
                try:
                    raw = base64.b64decode(c.value + "=" * (-len(c.value) % 4), altchars=b"-_", validate=True)
                except ValueError:
                    continue
                kind = "Python pickle" if re.match(rb"\x80[\x02-\x05].*\.$", raw, re.S) else "Java serialised object" if raw.startswith(b"\xac\xed\x00\x05") else ""
                if kind:
                    self.add(f"probe:deser:cookie:{c.name}", f"Cookie '{c.name}' holds a {kind}", "high", self.aud.base + "/", f"The value given to '{lb}' decodes to a {kind}. The value is not stored.",
                             "If the server rebuilds objects from a cookie, a changed cookie can run code.", "Store only an id in the cookie, or sign plain JSON.", ["CWE-502"], LIKELY)

    def _deser(self, url, fmt, where, label):
        p = urlparse(url).path
        self.add(f"probe:deser:{p}", f"{p} rebuilds objects from {fmt} text in {where} (unsafe deserialisation)", "critical", url,
                 f"A {fmt} document that asks for a 3-second pause delayed the answer twice; the same document with a zero pause did not ({label}). Only the pause was run.",
                 "Attackers can run their own code on the server.", "Use a plain data format and a safe loader (yaml.safe_load, json.loads). Never decode pickle or jsonpickle from users.", ["CWE-502"], CONF, "high")

    async def run(self, writes: bool):
        steps = [("identity comparison", self.identities), ("true/false SQL questions", self.boolean_sqli), ("directory and XML searches", self.directory)]
        if writes:
            steps += [("protected fields", self.protected_fields), ("uploads", self.uploads), ("object decoders", self.decoders), ("store and look again", self.store_and_look)]
        for name, fn in steps:
            try:
                await fn()
            except ScopeError as e:
                self.notes.append(f"{name}: stopped ({e})")
                break
            except Exception as e:  # noqa: BLE001 - one failing test must not hide the others; the reader is told
                self.notes.append(f"{name}: FAILED ({type(e).__name__}: {str(e)[:80]}), not assessed")
        return self


def _esc(v: str) -> str:
    import html
    return html.escape(v, quote=True).replace("&#x27;", "&#39;")


async def run(aud) -> tuple[list[Finding], str]:
    aud.g.require_profile("advanced")
    cfg = aud.auth_cfg
    sources = [("anonymous", aud.client, aud.crawl_res)] if aud.crawl_res else []
    sources += [(f"logged in as {k}", s.client, r) for k, (s, r) in aud._auth.items()]
    if not sources:
        return [], "no crawl result to work with"
    writes = bool(cfg and cfg.write_approved and (cfg.manifest or {}).get("disposable") is True)
    st = await Stateful(aud, sources).run(writes)
    return st.out, "; ".join(st.notes) + f"; {st.n} requests" + ("" if writes else "; tests that save or upload NOT run (need write approval and a manifest with \"disposable\": true)")


# ------------------------------------------------------------------------------------------------------------------------------------------
# Endpoints that only the page's JavaScript knows
CALL = re.compile(r"""(?:fetch|axios(?:\.(?P<ax>get|post|put|patch|delete))?|\$\.(?P<jq>get|post|getJSON|ajax)|\.open)\s*\(\s*(?:\{[^{}]{0,80}?url\s*:\s*)?(?:["'](?P<verb>GET|POST|PUT|PATCH|DELETE)["']\s*,\s*)?(?P<q>["'`])(?P<url>/?[\w][\w\-./${}?=&%+*'"() ]{1,160}?)(?P=q)""")


def mine_scripts(res, base: str, texts: list[tuple[str, str]], cap: int = 60) -> int:
    """Read fetch/XHR/jQuery/axios calls in the site's own scripts: address, method and field names. No request is sent here.
    texts: [(page address the script runs on, code)]. Writes are only registered; they are sent later if write tests are approved."""
    n = 0
    host = urlparse(base).hostname
    for page, code in texts:
        for m in CALL.finditer(code):
            raw = m.group("url")
            if n >= cap or raw.startswith(("http", "data:", "//")):
                continue
            tail = code[m.end():m.end() + 600].split("fetch(")[0]
            head, _, qs = raw.partition("?")
            head = re.sub(r"\$\{[^}]*\}", "1", head).split("'")[0].split('"')[0].strip()
            if not head or "{" in head or " " in head:
                continue
            url = urljoin(page, head)
            if urlparse(url).hostname != host or crawler.UNSAFE_URL.search(url) or crawler.STATIC_EXT.search(url):
                continue
            verb = (m.group("verb") or m.group("ax") or {"post": "post"}.get(m.group("jq") or "", "") or (re.search(r"""(?:method|type)\s*:\s*["'](\w+)""", tail[:300]) or [None, "get"])[1]).lower()
            if verb == "get":
                names = [k for k in re.findall(r"([A-Za-z_]\w*)=", qs)]
                url = urlunparse(urlparse(url)._replace(query=""))
                known = url in res.api_urls or url in res.pages
                if names:
                    res.params[url].update(names)
                    fixed = [(k, v) for k, v in parse_qsl(re.sub(r"\$\{[^}]*\}|['\"].*", "1", qs)) if k in names]
                    res.form_defaults.setdefault(url, fixed or [(k, "1") for k in names])
                res.api_urls.add(url)
                n += not known
            elif verb == "post":
                body = re.search(r"JSON\.stringify\(\s*\{([^{}]{1,400})\}", tail)
                names = re.findall(r"(?:^|,)\s*[\"']?([A-Za-z_]\w*)[\"']?\s*(?=[:,]|$)", body.group(1)) if body else re.findall(r"\.append\(\s*[\"'](\w+)", code[max(0, m.start() - 600):m.end() + 300])
                names += re.findall(r"[\"'&]([a-z_]\w*)=", tail[:300]) if not names else []
                if any(f["action_url"] == url for f in res.forms):
                    continue
                if names:
                    res.forms.append({"method": "post", "action": url, "action_url": url, "page": "", "id": "seed", "inputs": [{"name": k, "type": "text", "value": "", "autocomplete": ""} for k in dict.fromkeys(names)]})
                else:
                    res.post_endpoints.add(url)
                n += 1
    for page, code in texts:                                       # pages that only a script opens
        for to in crawler.SCRIPT_JUMP.findall(code):
            url = urljoin(page, to)
            if not crawler.UNSAFE_URL.search(url) and url not in res.pages and len(res.param_urls) < 400:
                res.param_urls[url] = page
                if "?" not in url:
                    res.api_urls.add(url)
    return n + built_forms(res, base, texts)


def built_forms(res, base: str, texts: list[tuple[str, str]]) -> int:
    """Forms that a script puts together itself: f = document.createElement('form'); f.method = 'POST'; input.name = 'sort'; ... Read only, nothing is sent here."""
    n = 0
    for page, code in texts:
        for m in re.finditer(r"""(\w+)\s*=\s*document\.createElement\(\s*["']form["']\s*\)""", code):
            part, v = code[m.end():m.end() + 4000], re.escape(m.group(1))
            part = re.split(r"\b" + v + r"\.submit\(", part)[0]
            how = re.search(r"\b" + v + r"""\.(?:method\s*=\s*|setAttribute\(\s*["']method["']\s*,\s*)["'](\w+)""", part)
            to = re.search(r"\b" + v + r"""\.(?:action\s*=\s*|setAttribute\(\s*["']action["']\s*,\s*)["'`]([^"'`$]+)""", part)
            names = list(dict.fromkeys(re.findall(r"""\.name\s*=\s*["']([\w\[\]-]{1,40})["']|setAttribute\(\s*["']name["']\s*,\s*["']([\w\[\]-]{1,40})""", part)))
            names = [a or b for a, b in names]
            url = urljoin(page, to.group(1) if to else page).split("#")[0]
            method = how.group(1).lower() if how else "get"
            if not names or urlparse(url).hostname != urlparse(base).hostname or crawler.UNSAFE_URL.search(url) or method not in ("get", "post"):
                continue
            if any(f["action_url"] == url and {x["name"] for x in f["inputs"]} >= set(names) for f in res.forms):
                continue
            res.forms.append({"method": method, "action": url, "action_url": url, "page": "", "id": "seed", "inputs": [{"name": k, "type": "text", "value": "", "autocomplete": ""} for k in names]})
            n += 1
    return n


def inline_scripts(res) -> list[tuple[str, str]]:
    out = []
    for u, t in res.texts.items():
        out += [(u, s) for s in re.findall(r"(?is)<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", t or "") if "(" in s]
    return out
