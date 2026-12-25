"""Multi-step testing: use the site like a person, then check what another person can do with the result.

  1. use the site      - every account fills in the forms it is shown, up to three steps deep. New pages that appear (the project just created, its share page, its comment box) are
                         added to the map, so all later tests reach them too.
  2. whose is it       - a record AEGIS made as account A carries an unguessable marker. Account B and a visitor then try to READ, CHANGE and DELETE it, and A looks again.
                         Only that second look by the owner counts as proof. Records that B is shown in B's own lists are treated as shared on purpose.
  3. order of steps    - the last form of a chain is sent by an account that never did the first steps.
  4. price from the browser - hidden price fields and negative quantities.

Runs only with write approval on a target declared disposable: filling in forms adds test records and can alter settings pages. Changing or deleting as ANOTHER person is tried
on AEGIS' own records only."""
from __future__ import annotations

import datetime
import difflib
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from ..scope import ScopeError
from . import access, auth, crawler
from .stateful import ADDRESSISH, CONF, LIKELY, MANUAL, SKIP_FIELD, TEXTY, Stateful, _name_of, privileged

FLOW_BUDGET = 900
ROUNDS = 3
NEVER_SEND = re.compile(r"(?i)(password|passwd|log-?in|sign-?in|register|sign-?up|logout|2fa|mfa|/users?/(edit|update)|deactivate|unsubscribe|install|restore|flush)")
DELETE_WORD = re.compile(r"(?i)delete|remove|destroy|trash")
MONEY = re.compile(r"(?i)^(unit_?)?(price|amount|total|cost|fee|sub_?total|grand_?total|discount)$")
QUANTITY = re.compile(r"(?i)^(qty|quantity|count|seats|tickets|units)$")
FINAL_STEP = re.compile(r"(?i)confirm|complete|finish|final|place|submit|pay|approve|activate|publish")
DONE_TEXT = re.compile(r"(?i)\b(thank you|success(ful(ly)?)?|completed?|confirmed|paid|approved|order placed|berjaya|terima kasih)\b")
LEAVE = re.compile(r"(?i)log-?out|sign-?out|delete|remove|destroy|unsubscribe|deactivate|revoke|purge|wipe|uninstall|install|clear-?cache|reset|cancel|reject|create-?db|init-?db|/setup")   # shop steps (cart, order, pay) ARE used here: the site is a throw-away copy
TOKENISH = re.compile(r"[0-9a-fA-F]{16,64}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|(?=[\w-]*\d)[A-Z0-9][\w-]{5,40}")
ID_FIELD = re.compile(r"(?i)(^|_)id$|^id_|Id$")


@dataclass
class Record:
    owner: str                      # account label
    url: str                        # where the owner can see it
    marker: str
    form: dict = field(default_factory=dict)
    ids: set = field(default_factory=set)
    api: bool = False


def _visible(html: str) -> str:
    """Page text without the values that a form merely repeats."""
    return re.sub(r"(?is)<(input|script|style)\b[^>]*>", " ", html)


def slots(url: str) -> list[tuple]:
    """Places in an address that hold a record number: digits, long hexadecimal ids, order codes such as ORD-2026-0007."""
    out = access._slots(url)
    p = urlparse(url)
    out += [("path", i, seg) for i, seg in enumerate(p.path.split("/")) if not seg.isdigit() and TOKENISH.fullmatch(seg) and "." not in seg]
    out += [("query", k, v) for k, v in crawler.parse_qsl(p.query) if (k, v) not in [(a, b) for _, a, b in out] and (v.isdigit() and re.search(r"(?i)id$|^no$|number", k) or not v.isdigit() and TOKENISH.fullmatch(v))]
    return out


def shape(url: str) -> str:
    u = url
    for sl in slots(url):
        u = access._with_id(u, sl, "{id}")
    return u.replace("%7Bid%7D", "{id}")


def _plain(text: str, names) -> str:
    """What a reader sees, without the names of the two test accounts (menus greet the user)."""
    t = re.sub(r"(?is)<(script|style|nav|header)\b.*?</\1>|<[^>]+>", " ", text)
    for n in names:
        t = re.sub(re.escape(n), "", t, flags=re.I) if len(n) >= 3 else t
    return re.sub(r"\s+", " ", t).strip()


def _in_two_weeks() -> datetime.date:
    return datetime.date.today() + datetime.timedelta(days=14)


def filler(x: dict, marker: str, base: str):
    """A value a careful person would type. None = leave the field out."""
    n, t, v = x["name"], x["type"], x.get("value") or ""
    if t in ("file", "reset", "image", "radio", "password"):
        return None
    if t in ("submit", "button"):
        return v                                                  # a named button without a value is sent empty, as browsers do: programs look for its name
    if v and t != "textarea":
        return v
    if x.get("options"):
        return next((o for o in x["options"] if re.match(r"(?i)add|create|new", o)), None) or next((o for o in x["options"] if not DELETE_WORD.search(o)), "")
    if t == "hidden" or SKIP_FIELD.search(n):
        return v
    if t == "email" or ADDRESSISH.search(n):
        return f"{marker}@bench.test"
    if t in ("date", "datetime-local", "time", "month"):
        d = _in_two_weeks()
        return {"date": d.isoformat(), "datetime-local": d.isoformat() + "T10:00", "time": "10:00", "month": d.isoformat()[:7]}[t]
    if t in ("number", "range") or QUANTITY.match(n) or ID_FIELD.search(n):
        return x.get("min") or "1"
    if t == "url" or re.search(r"(?i)(^|_)(url|link|website)$", n):
        return base + "/"
    if t == "tel" or re.search(r"(?i)phone|mobile", n):
        return "0123456789"
    if t == "color":
        return "#336699"
    if t in ("checkbox",):
        return "on"
    if t == "select":
        return v or "1"
    return marker


class Flows(Stateful):
    def __init__(self, aud, sources):
        super().__init__(aud, sources)
        self.records: list[Record] = []
        self.sent: set = set()
        self.chains: list[tuple] = []                              # (account, [form, form, ...], final text)
        self.new_pages = 0
        self.blocked = 0
        self.tested = 0
        self.unclear: list[str] = []
        self.own_pages: dict = {}

    async def req(self, client, url, method="GET", **kw):
        if self.n >= FLOW_BUDGET:
            raise ScopeError(f"request budget of {FLOW_BUDGET} reached")
        self.n = min(self.n, FLOW_BUDGET) + 1
        try:
            return await self.aud.get(url, method=method, client=client, **kw)
        except ScopeError:
            return None

    # ---------------------------------------------------------------- plumbing
    def _res(self, label):
        return next(r for lb, _, r in self.sources if lb == label)

    def _client(self, label):
        return next(c for lb, c, _ in self.sources if lb == label)

    @staticmethod
    def short(label):
        return label.replace("logged in as ", "")

    def is_priv(self, label):
        s = self.short(label)
        return label != "anonymous" and s in self.sessions and privileged(self.aud, s, _name_of(self.sessions, s))

    def absorb(self, label, url, r) -> list[dict]:
        """Put a page that appeared during the flow on the map: page, links' parameters, forms. Returns its forms."""
        res = self._res(label)
        if r is None:
            return []
        url = crawler.normalise(url)
        ctype = r.headers.get("content-type", "")
        fresh = url not in res.pages
        res.pages.setdefault(url, {"status": r.status_code, "depth": 9, "ctype": ctype.split(";")[0], "title": "", "size": len(r.content), "hash": "", "cache": r.headers.get("cache-control", "")})
        from .auth import _is_login_like
        if not (not fresh and label != "anonymous" and "html" in ctype and _is_login_like(r.text) and not _is_login_like(res.texts.get(url, ""))):      # signed out in between: keep the real page
            res.texts[url] = r.text[:600_000 if "html" in ctype else 60_000]
        for u in (url,):
            p = urlparse(u)
            if p.query:
                res.params[u.split("?")[0]].update(k for k in dict(crawler.parse_qsl(p.query)))
                res.param_urls[u] = u
        if "html" not in ctype:
            return []
        self.new_pages += fresh
        forms = []
        known = {(f["action_url"], tuple(x["name"] for x in f["inputs"])) for f in res.forms}
        for f in crawler.parse_html(r.text[:600_000]).forms:
            f["page"], f["action_url"] = url, crawler.normalise(urljoin(url, f["action"] or url))
            forms.append(f)
            if (f["action_url"], tuple(x["name"] for x in f["inputs"])) not in known:
                res.forms.append(f)
                if f["method"] == "get":
                    names = [x["name"] for x in f["inputs"] if x["type"] not in ("submit", "button", "password", "file")]
                    res.params[f["action_url"].split("?")[0]].update(names)
                    res.form_defaults.setdefault(f["action_url"].split("?")[0], [(x["name"], x.get("value") or "1") for x in f["inputs"] if x["type"] not in ("password", "file", "checkbox", "radio", "reset", "image")])
        return forms

    def _new_links(self, label, page, text) -> list[str]:
        res, out = self._res(label), []
        host = urlparse(self.aud.base).netloc
        for h in crawler.parse_html(text[:600_000]).links:
            u = crawler.normalise(urljoin(page, h)) if not h.startswith(("mailto:", "tel:", "javascript:", "#", "data:")) else ""
            if u and urlparse(u).netloc == host and u not in res.pages and u not in out and not LEAVE.search(u) and not crawler.SWITCH_LINK.search(u) and not crawler.STATIC_EXT.search(u) \
                    and shape(u) not in {shape(x) for x in out}:
                out.append(u)
        return out

    def _seen_links(self, label) -> set:
        """Every address the site had already shown to this account: anything else that carries a number after a form was sent is new."""
        res = self._res(label)
        out = set(res.pages)
        for u, t in res.texts.items():
            if "<a" in t:
                out |= {crawler.normalise(urljoin(u, h)) for h in crawler.parse_html(t).links}
        return out

    async def current(self, client, f) -> dict:
        """The same form as this account sees it now, with fresh hidden values."""
        if not f.get("page"):
            return f
        pg = await self.req(client, f["page"])
        if pg is None or "html" not in pg.headers.get("content-type", ""):
            return f
        names = {x["name"] for x in f["inputs"]}
        for g in crawler.parse_html(pg.text[:600_000]).forms:
            if g["method"] == f["method"] and {x["name"] for x in g["inputs"]} == names:
                return {**g, "page": f["page"], "action_url": crawler.normalise(urljoin(f["page"], g["action"] or f["page"]))}
        return f

    def _fill(self, f, marker, values=None) -> dict:
        data = {}
        for x in f["inputs"]:
            v = filler(x, marker, self.aud.base)
            if x["name"] and v is not None and not (x["type"] in ("submit", "button") and x["name"] in data):
                data[x["name"]] = v
        data.update(values or {})
        return data

    async def post(self, client, f, data):
        r = await self.req(client, f["action_url"], "POST", data=data)
        if r is not None and r.status_code in (400, 415, 422) and f.get("id") == "seed":
            r = await self.req(client, f["action_url"], "POST", json=data)
        return r

    # ---------------------------------------------------------------- 1: use the site
    async def use_site(self):
        order = sorted((s for s in self.sources if s[0] != "anonymous"), key=lambda s: self.is_priv(s[0])) or list(self.sources)
        for label, cl, res in order:
            late = re.compile(r"(?i)order|checkout|book|pay|confirm")          # first the forms that prepare something (cart), then those that need it
            todo = sorted(((f, [f]) for f in res.forms), key=lambda t: bool(late.search(t[0]["action_url"])))
            todo += [({"method": "post", "action": u, "action_url": u, "page": "", "id": "seed", "inputs": []}, []) for u in sorted(res.post_endpoints) if late.search(u)]
            for _ in range(ROUNDS):
                nxt = []
                for f, chain in todo:
                    if len(self.records) >= 24:
                        break
                    nxt += await self._send_one(label, cl, f, chain)
                todo = nxt
                if not todo:
                    break

    def _key(self, label, f):
        return (label if not self.is_priv(label) else "privileged", shape(f["action_url"]), tuple(sorted(x["name"] for x in f["inputs"])), tuple(x["value"] for x in f["inputs"] if x["name"] in ("action", "op", "do")))

    async def _changed(self, label, cl, f) -> list[tuple]:
        """Known pages about the same thing as this form (its address shares a word with theirs), opened again: a form that was not there before is the next step."""
        words = {w.rstrip("s") for w in re.findall(r"[a-z]{4,}", urlparse(f["action_url"]).path.lower())} - {"submit", "create", "index", "form", "send", "save", "admin", "html"}
        out = []
        for u, i in list(self._res(label).pages.items()):
            if len(out) < 3 and i.get("status") == 200 and not slots(u) and u != f.get("page") and not LEAVE.search(u) and any(w in urlparse(u).path.lower() for w in words):
                r = await self.req(cl, u)
                if r is not None and r.status_code == 200 and "html" in r.headers.get("content-type", ""):
                    out.append((u, r))
        return out

    async def _send_one(self, label, cl, f, chain):
        key = self._key(label, f)
        texts = [x for x in f["inputs"] if x["name"] and x["type"] in TEXTY + ("number",)]
        where = f["action_url"] + " " + " ".join(x.get("value") or "" for x in f["inputs"] if x["type"] in ("hidden", "submit", "button"))
        if f["method"] != "post" or key in self.sent or any(x["type"] in ("password", "file") for x in f["inputs"]) or LEAVE.search(where.split(" ")[0]) \
                or NEVER_SEND.search(where) or DELETE_WORD.search(where):
            return []
        self.sent.add(key)
        marker = "aeg" + secrets.token_hex(5)
        before = self._seen_links(label)
        now = await self.current(cl, f)
        r = await self.post(cl, now, self._fill(now, marker))
        if r is None or r.status_code >= 500:
            return []
        more = []
        final = crawler.normalise(str(r.url))
        if f["page"] == "" and final == crawler.normalise(f["action_url"]) and not f["inputs"] and r.status_code >= 400:
            return []
        html = "html" in r.headers.get("content-type", "")
        if r.status_code < 400 and not html:
            await self._api_record(label, cl, f, marker, r)
            for page, pr in await self._changed(label, cl, f):          # the answer is only data: the effect shows on the pages about the same thing (a cart, a list)
                more += [(g, chain + [g]) for g in self.absorb(label, page, pr) if self._key(label, g) not in self.sent]
            return more
        looked = [(final, r)] + await self._changed(label, cl, f)
        if f.get("page") and f["page"] != final:
            looked.append((f["page"], await self.req(cl, f["page"])))
        for page, pr in looked:
            if pr is None or pr.status_code >= 400:
                continue
            if page not in (final, f.get("page")):
                more += [(g, chain + [g]) for g in self.absorb(label, page, pr) if self._key(label, g) not in self.sent]
            for u in self._new_links(label, page, pr.text)[:6]:
                q = await self.req(cl, u)
                if q is not None and q.status_code < 400:
                    fs = self.absorb(label, u, q)
                    more += [(g, [g]) for g in fs]
                    if slots(u) and (marker in q.text or u not in before):
                        self._remember(label, u, marker if marker in q.text else "", f)
                    if marker in q.text:
                        for u2 in self._new_links(label, u, q.text)[:4]:       # the record's own pages: edit, share, export
                            q2 = await self.req(cl, u2)
                            if q2 is not None and q2.status_code < 400:
                                more += [(g, [g]) for g in self.absorb(label, u2, q2)]
                                if marker in q2.text and slots(u2):
                                    self._remember(label, u2, marker, f)
        if r.status_code < 400:
            fs = self.absorb(label, final, r)
            if slots(final) and (marker in r.text or shape(final) != shape(f["action_url"]) and final not in before and final != f.get("page")):
                self._remember(label, final, marker if marker in r.text else "", f)
            step = [g for g in fs if g["method"] == "post" and shape(g["action_url"]) != shape(f["action_url"])]
            more = [(g, chain + [g]) for g in step] + more
            if len(chain) > 1 and not step and DONE_TEXT.search(_visible(r.text)):
                self.chains.append((label, chain, r.text))
        return more

    def _remember(self, label, url, marker, form):
        if not any(x.owner == label and shape(x.url) == shape(url) and bool(x.marker) >= bool(marker) for x in self.records):
            self.records.append(Record(label, url, marker, form, {v for *_, v in slots(url)}))

    async def _api_record(self, label, cl, f, marker, r):
        """A JSON API answered the create call: find the address of the new record."""
        try:
            j = r.json()
        except ValueError:
            return
        flat = {}
        for o in (j, *(j.values() if isinstance(j, dict) else ())):
            if isinstance(o, dict):
                flat.update({k: v for k, v in o.items() if isinstance(v, (int, str))})
        rid = next((str(v) for k, v in flat.items() if ID_FIELD.search(k) and re.fullmatch(r"\d{1,12}|[0-9a-f-]{24,36}", str(v))), None)
        if rid is None:
            return
        url = f["action_url"].split("?")[0].rstrip("/") + "/" + rid
        q = await self.req(cl, url)
        if q is not None and q.status_code == 200 and marker in q.text:
            self._res(label).api_urls.add(url)
            self.records.append(Record(label, url, marker, f, {rid}, True))

    # ---------------------------------------------------------------- 2: whose is it
    async def _shared(self, label, marker) -> bool:
        """Is the record shown to this account in its own pages anyway (a public post, a team board)? The pages are opened once, after all records exist."""
        if label not in self.own_pages:
            cl, res = self._client(label), self._res(label)
            urls = [u for u, i in res.pages.items() if i.get("status") == 200 and i.get("depth", 9) < 9]
            texts = []
            for u in sorted(urls, key=lambda x: (len(slots(x)), len(x)))[:20] + sorted(res.api_urls)[:8]:
                r = await self.req(cl, u)
                texts.append(r.text[:400_000] if r is not None else "")
            self.own_pages[label] = "\n".join(texts)
        text = self.own_pages[label]
        return marker in text or marker.startswith("http") and urlparse(marker).path + ("?" + urlparse(marker).query if urlparse(marker).query else "") in text

    async def _same(self, rec, own, cl, label, ref, r) -> bool:
        if rec.marker:
            return rec.marker in r.text
        names = [_name_of(self.sessions, k) for k in self.sessions]
        a, b = _plain(ref.text, names), _plain(r.text, names)
        if len(a) < 30 or difflib.SequenceMatcher(None, a[:4000], b[:4000], autojunk=False).ratio() < 0.97:
            return False
        sl = slots(rec.url)[-1]
        v = sl[2]
        ghost = "987654321" if v.isdigit() else "".join("f" if c in "0123456789abcdefABCDEF" else c for c in v)
        g = await self.req(cl, access._with_id(rec.url, sl, ghost))
        return g is None or g.status_code != 200 or _plain(g.text, names)[:4000] != b[:4000]

    async def whose(self):
        people = [lb for lb, _, _ in self.sources]
        for rec in self.records[:12]:
            own = self._client(rec.owner)
            who = [lb for lb in people if lb != rec.owner and not (self.is_priv(lb) and not self.is_priv(rec.owner))]
            path = shape(urlparse(rec.url).path)
            hits, refused = [], []                                         # signed-in ordinary accounts that were let in / turned away
            for label in sorted(who, key=lambda x: x == "anonymous"):
                cl = self._client(label)
                ref = await self.req(own, rec.url)
                if ref is None or ref.status_code != 200 or rec.marker not in ref.text:
                    break
                self.tested += 1
                shared = await self._shared(label, rec.marker or rec.url)
                r = await self.req(cl, rec.url)
                seen = r is not None and r.status_code == 200 and await self._same(rec, own, cl, label, ref, r)
                name, whom = self.short(label), "any visitor" if label == "anonymous" else "another account"
                if seen and not shared and rec.owner != "anonymous":
                    self.add(f"access:bola-created:{path}:{name}", f"A record created by one account can be opened by {whom}: {path}", "high", rec.url,
                             (f"AEGIS created this record as '{self.short(rec.owner)}' with a random marker. The same address opened as '{name}' showed that marker" if rec.marker else
                              f"This address appeared for '{self.short(rec.owner)}' only after AEGIS used a form there. Opened as '{name}' it showed the same content; a number that does not exist did not")
                             + f", although none of the pages '{name}' is given leads to it.",
                             "People can read each other's records by changing the number in the address.",
                             "For every request, check on the server that the signed-in user owns that record or may see it. If these records are meant to be public, mark this as accepted.",
                             ["CWE-639", "CWE-862"], CONF if rec.marker and label == "anonymous" else LIKELY, "high" if rec.marker else "medium", cat="access-control")
                    if label != "anonymous":
                        hits.append(self.out[-1])
                elif not seen:
                    self.blocked += 1
                    if label != "anonymous":
                        refused.append(name)
                await self._change(rec, label, own, cl, path, name, whom)
            if hits and refused:                                          # the site does tell accounts apart: the one let in may be a colleague
                for f in hits:
                    f.verification, f.confidence = MANUAL, "low"
                    f.evidence += f" But '{refused[0]}' was refused at the same address, so the site does check something: if both accounts belong to one team, this can be intended. A person has to decide."
            await self._delete(rec, who, own, path)

    async def two_visitors(self):
        """A site without accounts keeps a visitor's list, basket or order behind a number. Can a second visitor, with a browser of its own, open and change it?"""
        own = self._client("anonymous") if self.sources[0][0] == "anonymous" else None
        for rec in [r for r in self.records if r.owner == "anonymous"][:5] if own else []:
            path = shape(urlparse(rec.url).path)
            async with auth._new_client(verify=not self.aud.auth_cfg.allow_invalid_tls) as second:
                ref, r = await self.req(own, rec.url), await self.req(second, rec.url)
                if ref is None or r is None or r.status_code != 200 or not (rec.marker in r.text if rec.marker else _plain(ref.text, []) == _plain(r.text, [])):
                    self.blocked += r is not None
                    continue
                self.tested += 1
                changed = False
                for g in crawler.parse_html(r.text[:600_000]).forms:
                    act = urljoin(rec.url, g["action"] or rec.url)
                    vals = {x.get("value") for x in g["inputs"]} | {v for *_, v in slots(act)}
                    if g["method"] != "post" or not rec.ids & vals or DELETE_WORD.search(act + " " + " ".join(f"{x['name']} {x.get('value')}" for x in g["inputs"])):
                        continue
                    a, b = _plain((await self.req(own, rec.url)).text, []), _plain((await self.req(own, rec.url)).text, [])
                    await self.post(second, g | {"action_url": act}, self._fill(g, "aeg" + secrets.token_hex(4)))
                    c = await self.req(own, rec.url)
                    changed = a == b and c is not None and c.status_code == 200 and _plain(c.text, []) != b
                    break
            if changed:
                self.add(f"access:bola-write:{path}:second visitor", f"A list or record of one visitor can be CHANGED by another visitor: {path}", "medium", rec.url,
                         "AEGIS created this record as one visitor. A second visitor, with no cookie of the first, opened the same address and sent the form on it: the first visitor then saw the change.",
                         "Everyone who sees or guesses the address (browser history, a shared link, a log file) can change somebody else's list or order.",
                         "Tie the record to the visitor's own session cookie, and ask for it before every change. For sharing, make a separate read-only address.", ["CWE-639", "CWE-862"], CONF, "high", cat="access-control")
            elif rec.marker:
                self.add(f"access:bola-created:{path}:second visitor", f"A record of one visitor can be opened by anyone who has its address: {path}", "low", rec.url,
                         "AEGIS created this record as one visitor and opened it as another. If the address is meant to be shared, this is fine.", "Records can be read by people who find or guess the address.",
                         "Tie private records to the visitor's own session.", ["CWE-639"], MANUAL, "low", cat="access-control")

    async def _change(self, rec, label, own, cl, path, name, whom):
        if not rec.marker:
            return
        new = "aeg" + secrets.token_hex(5)
        if rec.api:
            fld = next((x["name"] for x in rec.form["inputs"] if x["type"] in TEXTY and not SKIP_FIELD.search(x["name"])), None)
            if not fld:
                return
            for m in ("PUT", "PATCH"):
                r = await self.req(cl, rec.url, m, json={**self._fill(rec.form, rec.marker), fld: new})
                if r is not None and r.status_code < 400:
                    break
        else:
            pg = await self.req(own, rec.url)
            forms = []
            for u in [rec.url] + ([v for v in (urljoin(rec.url, h) for h in crawler.parse_html(pg.text).links) if re.search(r"(?i)edit|update", v) and rec.ids & {s for *_, s in slots(v)}][:2] if pg is not None else []):
                q = await self.req(own, u)
                for g in crawler.parse_html(q.text[:600_000]).forms if q is not None else []:
                    fl = next((x["name"] for x in g["inputs"] if x["type"] in TEXTY and rec.marker in (x.get("value") or "")), None)
                    if g["method"] == "post" and fl:
                        forms.append(({**g, "page": u, "action_url": urljoin(u, g["action"] or u)}, fl))
            if not forms:
                return
            f, fld = forms[0]
            data = {**self._fill(f, rec.marker), fld: new}
            tok = [x["name"] for x in f["inputs"] if SKIP_FIELD.search(x["name"])]
            if tok:                                                       # an anti-forgery token belongs to a session: use one of B's own
                mine = await self._own_token(label, tok)
                if not mine:
                    self.unclear.append(f"change {path} as {name}: no anti-forgery token of that account at hand")
                    return
                data.update(mine)
            await self.post(cl, f, data)
        after = await self.req(own, rec.url)
        if after is not None and new in after.text:
            rec.marker = new if rec.marker not in after.text else rec.marker
            self.add(f"access:bola-write:{path}:{name}", f"A record created by one account can be CHANGED by {whom}: {path}", "critical", rec.url,
                     f"AEGIS created the record as '{self.short(rec.owner)}'. A change sent as '{name}' was accepted: when the owner opened the record again, it held the other account's random text.",
                     "People can change each other's records.", "Check ownership on the server in every update, not only when the edit page is drawn.", ["CWE-639", "CWE-862"], CONF, "high", cat="access-control")

    async def _own_token(self, label, names) -> dict:
        for f in self._res(label).forms:
            if set(names) <= {x["name"] for x in f["inputs"]} and f.get("page"):
                f = await self.current(self._client(label), f)
                got = {x["name"]: x["value"] for x in f["inputs"] if x["name"] in names and x.get("value")}
                if got:
                    return got
        return {}

    def _delete_calls(self, page_url, text, rec) -> list[tuple]:
        """Ways the owner's page offers to delete this record: a form, or a call in the page's script. Only calls that carry this record's own number are used."""
        out = []
        for g in crawler.parse_html(text[:600_000]).forms:
            act = urljoin(page_url, g["action"] or page_url)
            vals = {x.get("value") for x in g["inputs"]} | {s for *_, s in slots(act)}
            if g["method"] == "post" and rec.ids & vals and DELETE_WORD.search(act + " " + " ".join(f"{x['name']} {x.get('value')}" for x in g["inputs"])):
                out.append((act, "POST", "data", {x["name"]: x.get("value") or "" for x in g["inputs"] if x["name"]}))
        return out

    async def _delete(self, rec, who, own, path):
        pg = await self.req(own, rec.url)
        if pg is None or pg.status_code != 200 or rec.marker not in pg.text:
            return
        calls = [(rec.url, "DELETE", "", {})] if rec.api else self._delete_calls(rec.url, pg.text, rec)
        if not rec.api and not calls:
            lst = rec.form.get("page")
            r = await self.req(own, lst) if lst else None
            calls = self._delete_calls(lst, r.text, rec) if r is not None else []
        if not calls:                                                   # delete addresses known from the source code, used with this record's own number only
            word = set(re.findall(r"[a-z]{4,}", urlparse(rec.url).path.lower()))
            for u, m, names in self._res(rec.owner).delete_calls:
                rid = next(iter(rec.ids), "")
                target = re.sub(r"<[^>]+>|\{[^}]+\}", rid, u)
                key = next((n for n in names if re.search(r"(?i)id$", n)), None)
                if rid and (key or target != u) and any(w.rstrip("s") in u.lower() for w in word):
                    calls.append((target, m, "data", {key: rid} if key else {}))
        for url, m, kind, data in calls[:2]:
            for label in sorted(who, key=lambda x: x == "anonymous"):
                body = dict(data)
                tok = [k for k in body if SKIP_FIELD.search(k)]
                if tok:
                    mine = await self._own_token(label, tok)
                    if not mine:
                        self.unclear.append(f"delete {path} as {self.short(label)}: no anti-forgery token of that account at hand")
                        continue
                    body.update(mine)
                self.tested += 1
                r = await self.req(self._client(label), url, m, **({kind: body} if kind else {}))
                after = await self.req(own, rec.url)
                if r is not None and after is not None and after.status_code < 500 and (rec.marker not in after.text if rec.marker else after.status_code in (404, 410)):
                    name, whom = self.short(label), "any visitor" if label == "anonymous" else "another account"
                    self.add(f"access:bola-delete:{shape(urlparse(url).path)}:{name}", f"A record created by one account can be DELETED by {whom}: {path}", "critical", url,
                             f"AEGIS created the record as '{self.short(rec.owner)}'. After a delete sent as '{name}', the owner could no longer open it (HTTP {after.status_code}). It was AEGIS' own test record.",
                             "People can destroy each other's records.", "Check ownership on the server before deleting.", ["CWE-639", "CWE-862"], CONF, "high", cat="access-control")
                    return
                self.blocked += 1

    async def action_api(self):
        """One address that does everything by an `action` word (add, get, delete). The words come from the source code or the page's own scripts. A adds, B deletes, A looks."""
        for label, cl, res in self.sources:
            if label == "anonymous" or self.is_priv(label):
                continue
            for f in list(res.forms):
                act = next((x for x in f["inputs"] if re.fullmatch(r"(?i)action|op|do|cmd", x["name"]) and x.get("options")), None)
                url = f["action_url"].split("?")[0]
                if not act or ("crud", url) in self.sent:
                    continue
                opts = act["options"]
                mk = next((o for o in opts if re.match(r"(?i)add|create|new|insert", o)), None)
                rm = next((o for o in opts if re.match(r"(?i)delete|remove|destroy", o)), None)
                rd = next((o for o in opts if re.match(r"(?i)get|view|read|show", o)), None)
                others = [lb for lb, _, _ in self.sources if lb not in (label, "anonymous") and not self.is_priv(lb)]
                if not (mk and rm and rd):
                    continue
                marker = "aeg" + secrets.token_hex(5)
                body = {act["name"]: mk}
                own_ids = [x["name"] for x in f["inputs"] if ID_FIELD.search(x["name"])]
                for x in f["inputs"]:
                    if x is act or x["name"] in own_ids:
                        continue
                    body[x["name"]] = filler({**x, "value": ""}, marker, self.aud.base) or ""
                for n in own_ids:                                          # task_id: a task this account made a moment ago
                    stem = re.sub(r"(?i)_?id$", "", n).lower()
                    v = next((next(iter(r.ids)) for r in reversed(self.records) if r.owner == label and stem and stem in r.url.lower() and r.ids), None)
                    if v:
                        body[n] = v
                r = await self.req(cl, url, "POST", data=body)
                try:
                    j = r.json() if r is not None and r.status_code < 300 else {}
                except ValueError:
                    j = {}
                key = next((k for k, v in j.items() if ID_FIELD.search(k) and k in own_ids + ["id"] and str(v).isdigit()), None) if isinstance(j, dict) else None
                if not key:
                    continue
                self.sent.add(("crud", url))
                rid = str(j[key])
                look = {act["name"]: rd, key: rid}
                seen = None
                for m, kw in (("GET", {"params": look}), ("POST", {"data": look})):
                    q = await self.req(cl, url, m, **kw)
                    if q is not None and marker in q.text:
                        seen = (m, kw)
                        break
                for n in range(int(rid) - 1, max(0, int(rid) - 90), -1) if not seen else ():      # some programs answer with the number of a log line: A looks for its own marker below it
                    q = await self.req(cl, url, params={act["name"]: rd, key: str(n)})
                    if q is not None and marker in q.text:
                        rid, seen = str(n), ("GET", {"params": {act["name"]: rd, key: str(n)}})
                        break
                if not seen:
                    self.unclear.append(f"{urlparse(url).path}: added a record but could not find it again")
                    continue
                for b in others + ["anonymous"]:
                    if b not in [lb for lb, _, _ in self.sources]:
                        continue
                    name = self.short(b)
                    self.tested += 1
                    q = await self.req(self._client(b), url, seen[0], **seen[1])
                    if q is not None and marker in q.text:
                        self.add(f"access:bola-created:{urlparse(url).path}:{name}", f"A record created by one account can be read by {'any visitor' if b == 'anonymous' else 'another account'}: {urlparse(url).path}", "high", url,
                                 f"'{self.short(label)}' added a record with a random marker. The request {rd} with its number, sent as '{name}', returned the marker.", "People can read each other's records.",
                                 "Check ownership on the server for every action.", ["CWE-639", "CWE-862"], LIKELY, "high", cat="access-control")
                    await self.req(self._client(b), url, "POST", data={act["name"]: rm, key: rid})
                    after = await self.req(cl, url, seen[0], **seen[1])
                    if after is not None and after.status_code < 500 and marker not in after.text:
                        self.add(f"access:bola-delete:{urlparse(url).path}:{name}", f"A record created by one account can be DELETED by {'any visitor' if b == 'anonymous' else 'another account'}: {urlparse(url).path}", "critical", url,
                                 f"'{self.short(label)}' added a record. After the request {rm} with its number, sent as '{name}', the owner could no longer read it. It was AEGIS' own test record.",
                                 "People can destroy each other's records.", "Check ownership on the server before deleting.", ["CWE-639", "CWE-862"], CONF, "high", cat="access-control")
                        break
                    self.blocked += 1

    # ---------------------------------------------------------------- 3: order of steps
    async def order(self):
        for owner, chain, done in self.chains[:4]:
            last = chain[-1]
            others = [lb for lb, _, _ in self.sources if lb not in (owner, "anonymous") and self.is_priv(lb) == self.is_priv(owner)]
            if not others or not FINAL_STEP.search(last["action_url"] + " " + " ".join(x.get("value") or "" for x in last["inputs"])):
                continue
            b = others[0]
            path = shape(urlparse(last["action_url"]).path)
            data = self._fill(last, "aeg" + secrets.token_hex(5))
            tok = [k for k in data if SKIP_FIELD.search(k)]
            if tok:
                data.update(await self._own_token(b, tok))
            self.tested += 1
            r = await self.req(self._client(b), last["action_url"], "POST", data=data)
            if r is None:
                continue
            word = DONE_TEXT.search(_visible(done)).group(0).lower()
            if any(ID_FIELD.search(k) or re.fullmatch(r"\d{1,12}", str(v)) for k, v in data.items()) or slots(last["action_url"]):
                if r.status_code < 400 and word in _visible(r.text).lower():
                    self.add(f"inconclusive:flow-order:{path}", f"The last step {path} may be possible without the earlier steps", "info", last["action_url"],
                             f"'{self.short(b)}' never did steps 1 to {len(chain) - 1}, sent only the last form and saw the same closing word ('{word}'). The form carries a record number, so a person has to check what really happened.",
                             "", "Keep the progress of a multi-step process on the server and refuse a step whose earlier steps are missing.", ["CWE-841"], MANUAL, "low", cat="business-logic")
            elif r.status_code < 400 and word in _visible(r.text).lower():
                self.add(f"flow:step-skipped:{path}", f"The last step {path} works without the steps before it", "medium", last["action_url"],
                         f"'{self.short(owner)}' needed {len(chain)} forms to reach '{word}'. '{self.short(b)}' sent only the last one, never having opened the others, and got '{word}' as well.",
                         "Checks placed in the earlier steps (payment, approval, identity) can be avoided.", "Keep the progress of a multi-step process on the server and refuse a step whose earlier steps are missing.",
                         ["CWE-841"], LIKELY, "medium", cat="business-logic")

    # ---------------------------------------------------------------- 4: values the browser must not decide
    async def money(self):
        done = 0
        for label, cl, res in self.sources:
            for f in list(res.forms):
                if f["method"] != "post" or done >= 6 or LEAVE.search(f["action_url"]):
                    continue
                price = next((x for x in f["inputs"] if MONEY.match(x["name"]) and x["type"] == "hidden" and re.fullmatch(r"\d+(\.\d+)?", x.get("value") or "")), None)
                qty = next((x for x in f["inputs"] if QUANTITY.match(x["name"])), None)
                path = urlparse(f["action_url"]).path
                if price:
                    done += 1
                    odd = f"{secrets.randbelow(80) + 10}.{secrets.randbelow(80) + 11}"
                    now = await self.current(cl, f)
                    r = await self.post(cl, now, self._fill(now, "aeg" + secrets.token_hex(4), {price["name"]: odd}))
                    if r is not None and r.status_code < 400 and re.search(rf"(?<![\d.]){re.escape(odd)}(?!\d)", _visible(r.text)):
                        self.add(f"flow:client-price:{path}:{price['name']}", f"{path} takes the price from the browser", "high", f["action_url"],
                                 f"The hidden field '{price['name']}' held {price['value']}. AEGIS sent {odd} instead ({label}) and the next page used {odd}.",
                                 "Customers can choose their own price.", "Look the price up on the server from the product number; never accept it from the form.", ["CWE-472", "CWE-602"], LIKELY, "medium", cat="business-logic")
                if qty:
                    done += 1
                    now = await self.current(cl, f)
                    r = await self.post(cl, now, self._fill(now, "aeg" + secrets.token_hex(4), {qty["name"]: "-3"}))
                    if r is not None and r.status_code < 400 and re.search(r"(?i)(total|amount|subtotal|price|jumlah)[^<>]{0,20}(<[^>]*>\s*){0,4}(RM|\$|€|£|USD|MYR)?\s*-\s*(RM|\$|€|£)?\s*\d", _visible(r.text)):
                        self.add(f"flow:negative-quantity:{path}:{qty['name']}", f"{path} accepts a negative quantity", "high", f["action_url"],
                                 f"'{qty['name']}' = -3 was accepted ({label}) and the next page showed a negative amount.", "Customers can lower a bill or credit themselves.",
                                 "Refuse quantities below 1 on the server.", ["CWE-840", "CWE-20"], LIKELY, "medium", cat="business-logic")

    async def go(self):
        for name, fn in (("use the site", self.use_site), ("whose record is it", self.whose), ("two visitors", self.two_visitors), ("add, read, delete by action word", self.action_api), ("order of steps", self.order), ("prices and quantities", self.money)):
            try:
                await fn()
            except ScopeError as e:
                self.notes.append(f"{name}: stopped ({e}), the rest NOT assessed")
                break
            except Exception as e:  # noqa: BLE001 - one failing part must not hide the others; the reader is told
                self.notes.append(f"{name}: FAILED ({type(e).__name__}: {str(e)[:80]}), not assessed")
        return self


async def run(aud) -> tuple[list, str]:
    aud.g.require_profile("advanced")
    cfg = aud.auth_cfg
    if not (cfg and cfg.write_approved and (cfg.manifest or {}).get("disposable") is True):
        return [], "NOT run: creating records needs write approval and a manifest with \"disposable\": true"
    sources = [("anonymous", aud.client, aud.crawl_res)] if aud.crawl_res else []
    sources += [(f"logged in as {k}", s.client, r) for k, (s, r) in aud._auth.items()]
    if not sources:
        return [], "no crawl result to work with"
    f = await Flows(aud, sources).go()
    ordinary = [k for k in aud._auth if not f.is_priv(f"logged in as {k}")]
    note = (f"{len(f.sent)} forms used, {f.new_pages} new pages found that way, {len(f.records)} own records created, {f.tested} attempts by another person, {f.blocked} refused"
            + (f"; {len(f.unclear)} INCONCLUSIVE: " + "; ".join(f.unclear[:4]) if f.unclear else "") + ("" if len(ordinary) > 1 else "; fewer than two ordinary accounts, so account against account was NOT compared")
            + (" | " + "; ".join(f.notes) if f.notes else "") + f"; {f.n} requests")
    return f.out, note
