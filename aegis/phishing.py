"""Phishing: is this message or link trying to trick me, and has somebody registered a name that looks like mine?

  analyse_url(url)      - reads the address only. The link is NEVER opened.
  analyse_email(bytes)  - reads a saved message (.eml): who it claims to be from, what the receiving mail server said about it, where its links really go, what is attached.
  lookalikes(domain)    - names that a careless eye takes for `domain`, and which of them exist (DNS questions only).

Every sign is explained and has a weight; the total gives `phishing`, `suspicious` or `no signs found`. The last one is not a promise: a message from a hacked real mailbox shows no
technical sign at all. Attachments are listed and never opened, apart from the file names inside a ZIP."""
from __future__ import annotations

import email
import email.policy
import io
import ipaddress
import re
import unicodedata
import zipfile
from dataclasses import dataclass, field
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import unquote, urlparse

# brand word -> domains that really belong to it (often imitated, world and Malaysia)
BRANDS = {
    "paypal": ("paypal.com",), "microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "windows.com"), "office365": ("office.com", "microsoft.com"),
    "google": ("google.com", "google.com.my", "youtube.com", "gmail.com", "withgoogle.com"), "apple": ("apple.com", "icloud.com"), "icloud": ("icloud.com", "apple.com"),
    "amazon": ("amazon.com", "amazon.sg", "amazonaws.com"), "netflix": ("netflix.com",), "facebook": ("facebook.com", "facebookmail.com", "fb.com", "meta.com"), "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com", "whatsapp.net"), "telegram": ("telegram.org", "t.me"), "linkedin": ("linkedin.com",), "dhl": ("dhl.com", "dhl.com.my"), "fedex": ("fedex.com",),
    "shopee": ("shopee.com.my", "shopee.com", "shopee.sg"), "lazada": ("lazada.com.my", "lazada.com", "lazada.sg"), "maybank": ("maybank2u.com.my", "maybank.com", "maybank.com.my", "maybank2e.net"),
    "cimb": ("cimb.com.my", "cimb.com", "cimbclicks.com.my"), "publicbank": ("publicbank.com.my", "pbebank.com"), "pbebank": ("pbebank.com", "publicbank.com.my"), "rhb": ("rhbgroup.com",),
    "bankislam": ("bankislam.com", "bankislam.com.my"), "hongleong": ("hlb.com.my", "hongleongconnect.my"), "ambank": ("ambank.com.my", "ambankgroup.com"), "tngdigital": ("tngdigital.com.my", "touchngo.com.my"),
    "touchngo": ("touchngo.com.my", "tngdigital.com.my"), "poslaju": ("pos.com.my", "poslaju.com.my"), "lhdn": ("hasil.gov.my",), "hasil": ("hasil.gov.my",), "kwsp": ("kwsp.gov.my",), "mysejahtera": ("malaysia.gov.my",),
    "bnm": ("bnm.gov.my",), "delima": ("moe-dl.edu.my", "moe.gov.my"), "dropbox": ("dropbox.com",), "docusign": ("docusign.com", "docusign.net"), "binance": ("binance.com",), "coinbase": ("coinbase.com",)}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly", "s.id", "shorturl.at", "rb.gy", "tiny.cc", "buff.ly", "t.ly", "lnkd.in"}
FREE_HOSTS = ("weebly.com", "wixsite.com", "000webhostapp.com", "blogspot.com", "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "netlify.app", "vercel.app", "glitch.me", "github.io", "herokuapp.com",
              "ngrok.io", "ngrok-free.app", "trycloudflare.com", "duckdns.org", "webflow.io", "godaddysites.com", "forms.gle", "r2.dev")
RISKY_TLD = {"zip", "mov", "top", "xyz", "icu", "click", "link", "cam", "rest", "gq", "cf", "tk", "ml", "ga", "buzz", "cyou", "monster", "quest", "sbs", "cfd", "lol", "bond"}
FREEMAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com", "icloud.com", "ymail.com"}
TWO_LEVEL = {"com", "co", "org", "net", "gov", "edu", "ac", "mil", "or", "ne", "go"}
RUNS = re.compile(r"(?i)\.(exe|scr|pif|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi|msix|appx|jar|lnk|reg|cpl|dll|iso|img|vhdx?|one|apk|dmg|pkg|xll|chm|url|settingcontent-ms)$")
MACRO = re.compile(r"(?i)\.(docm|xlsm|pptm|dotm|xltm|xlam|xlsb|ppam)$")
WEB_FILE = re.compile(r"(?i)\.(html?|shtml|xhtml|svg|mht(ml)?)$")
ARCHIVE = re.compile(r"(?i)\.(zip|rar|7z|gz|tar|cab|ace|arj|z)$")
DOUBLE = re.compile(r"(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|csv)\s*\.[a-z0-9]{2,5}$")
PRESSURE = [(re.compile(p, re.I), why) for p, why in (
    (r"\b(within|in the next) \d+ ?(hours?|minutes?|days?)\b|\b(immediately|urgent(ly)?|final (notice|warning)|last (chance|reminder))\b|\b(segera|dalam tempoh \d+ jam|notis terakhir|amaran terakhir)\b", "pressure to act fast"),
    (r"account.{0,40}(suspend|lock|clos|limit|terminat|deactivat|disabl)|(suspend|lock|clos|limit|terminat|deactivat|disabl)\w*.{0,30}account|akaun.{0,40}(digantung|disekat|ditutup|dibekukan)", "threat about an account"),
    (r"(verify|confirm|update|validate|re-?activate).{0,40}(account|identity|password|payment|billing|details|information)|(sahkan|kemas ?kini).{0,40}(akaun|maklumat|kata laluan|butiran)", "asks to confirm personal or login details"),
    (r"\b(otp|tac|one[- ]time (password|code|pin)|cvv|pin number|kata laluan|nombor pin)\b", "talks about codes or passwords that nobody may ask for"),
    (r"gift ?cards?|wire transfer|bank details (have )?changed|new (bank )?account number|bitcoin|crypto wallet|western union|akaun bank baharu", "asks for money in a way that cannot be undone"),
    (r"you('ve| have) won|lottery|inheritance|unclaimed|lucky (winner|draw)|tahniah.{0,40}(menang|terpilih)|bantuan (kerajaan|tunai)", "promises money or a prize"))]
CONFUSABLE = {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ո": "n", "ɡ": "g", "ι": "i", "ο": "o", "α": "a", "ν": "v", "ρ": "p", "τ": "t", "κ": "k", "ı": "i", "ł": "l", "ӏ": "l"}
EXTRA = re.compile(r"(?i)(log-?in|sign-?in|secure|security|verify|verification|account|support|help|service|update|online|web|my|pay|payment|bank|alert|team|center|centre|portal|official|kemaskini|semak|\d)+")
SWAPS = {"rn": "m", "vv": "w", "cl": "d", "0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "8": "b"}


@dataclass
class Sign:
    weight: int
    code: str
    text: str


@dataclass
class Report:
    subject: str
    signs: list[Sign] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, weight, code, text):
        if not any(s.code == code and s.text == text for s in self.signs):
            self.signs.append(Sign(weight, code, text))

    @property
    def score(self) -> int:
        best: dict[str, int] = {}
        for s in self.signs:                                       # ten links with the same trick are one trick
            best[s.code] = max(best.get(s.code, 0), s.weight)
        return sum(best.values())

    @property
    def verdict(self) -> str:
        return "phishing" if self.score >= 60 else "suspicious" if self.score >= 25 else "no signs found"

    def advice(self) -> list[str]:
        if self.verdict == "no signs found":
            return ["No technical sign of phishing was found. That is not proof that it is honest: a message from a hacked real mailbox looks clean.",
                    "If it asks for money, codes or a password, call the sender on a number you already know."]
        return ["Do not click, do not reply, do not open the attachment.", "Open the real site by typing its address yourself, or call the organisation on a number you already know.",
                "Report it to your mail provider ('Report phishing') and to your IT person. In Malaysia: Cyber999 (MyCERT), and the National Scam Response Centre on 997 if money or bank details were given.",
                "If a password was already typed: change it everywhere it is used and switch on two-step verification."]

    def text(self) -> str:
        head = {"phishing": "VERY LIKELY PHISHING", "suspicious": "SUSPICIOUS", "no signs found": "NO SIGNS FOUND"}[self.verdict]
        out = [f"{head} ({self.score} points): {self.subject}"]
        out += [f"  [{s.weight:>2}] {s.text}" for s in sorted(self.signs, key=lambda s: -s.weight)]
        out += [f"  note: {n}" for n in self.notes] + ["What to do:"] + [f"  - {a}" for a in self.advice()]
        return "\n".join(out)

    def to_dict(self) -> dict:
        return {"subject": self.subject, "verdict": self.verdict, "score": self.score, "signs": [s.__dict__ for s in self.signs], "links": self.links[:50], "attachments": self.attachments, "notes": self.notes, "advice": self.advice()}


# ------------------------------------------------------------------------------------------------------------ names
def registered(host: str) -> str:
    """The part of a host name that somebody bought: login.bank.com.my -> bank.com.my"""
    p = host.lower().rstrip(".").split(".")
    n = 3 if len(p) >= 3 and p[-2] in TWO_LEVEL and len(p[-1]) == 2 else 2
    return ".".join(p[-n:])


def to_unicode(host: str) -> str:
    try:
        return ".".join(x.encode().decode("idna") if x.startswith("xn--") else x for x in host.split("."))
    except (UnicodeError, ValueError):
        return host


def skeleton(name: str) -> str:
    """How the name looks to a careless eye."""
    s = "".join(CONFUSABLE.get(c, c) for c in unicodedata.normalize("NFKD", name.lower()) if not unicodedata.combining(c))
    for a, b in SWAPS.items():
        s = s.replace(a, b)
    return s.replace("-", "").replace("i", "l")


def _distance(a: str, b: str) -> int:
    """Edits between two words; two swapped neighbours count as one."""
    prev2, prev = [], list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        cur = [i]
        for j, y in enumerate(b, 1):
            c = min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (x != y))
            if i > 1 and j > 1 and x == b[j - 2] and a[i - 2] == y:
                c = min(c, prev2[j - 2] + 1)
            cur.append(c)
        prev2, prev = prev, cur
    return prev[-1]


# names that the companies themselves use beside their main one
GENUINE = {"google-analytics.com", "googletagmanager.com", "googleapis.com", "googlesyndication.com", "googleadservices.com", "googleusercontent.com", "googlevideo.com", "youtube-nocookie.com", "facebook.net", "ssl-images-amazon.com", "media-amazon.com", "amazonaws.com",
           "cdn-apple.com", "paypalobjects.com", "microsoftonline.com", "windows.net", "azureedge.net", "office365.com", "live.com", "whatsapp.net", "cloudflareinsights.com"}


def imitates(host: str, own: tuple = ()) -> str:
    """Which known name this host pretends to be, or ''."""
    u = to_unicode(host.lower())
    reg = registered(u)
    word = reg.split(".")[0]
    good = {d for ds in BRANDS.values() for d in ds} | {registered(o) for o in own}
    if reg in good or reg in GENUINE:
        return ""
    for o in own:
        w = registered(o).split(".")[0]
        if len(w) >= 4 and (skeleton(word) == skeleton(w) or len(w) >= 6 and _distance(word, w) == 1):
            return registered(o)
    for brand, ds in BRANDS.items():
        names = {d.split(".")[0] for d in ds} | {brand}
        if any(skeleton(word) == skeleton(n) and len(n) >= 4 and (word != n or not any(reg.split(".")[0] == d.split(".")[0] for d in ds) or reg.split(".")[-1] in RISKY_TLD) for n in names):
            return ds[0]
        if any(len(n) >= 6 and _distance(word, n) == 1 for n in names):
            return ds[0]
        if any(tok != n and len(n) >= 5 and skeleton(tok) == skeleton(n) for tok in word.split("-")[:-1] + word.split("-")[1:] for n in names):
            return ds[0]                                                  # paypa1-cdn.com
        joined = word.replace("-", "")
        for n in names:
            if len(n) >= 4 and re.search(rf"(^|[.\-]){re.escape(n)}($|[.\-])", u) or len(n) >= 6 and n in joined and EXTRA.fullmatch(joined.replace(n, "", 1)):
                return ds[0]
    return ""


def analyse_url(url: str, own: tuple = (), rep: Report | None = None) -> Report:
    """Reads the address only: nothing is opened."""
    rep = rep or Report(url[:200])
    raw = url.strip()
    if re.match(r"(?i)(javascript|data|vbscript|file):", raw):
        rep.add(50, "url-scheme", f"the link runs code or shows a hidden page instead of opening a site ({raw.split(':')[0]}:)")
        return rep
    try:
        p = urlparse(raw if "://" in raw else "http://" + raw)
        host = (p.hostname or "").rstrip(".")
    except ValueError:
        rep.add(25, "url-broken", "the address is malformed on purpose or by accident")
        return rep
    if not host:
        return rep
    show = to_unicode(host)
    if "@" in p.netloc:
        rep.add(45, "url-at", f"everything before the @ is decoration: the link really goes to {show}")
    try:
        ipaddress.ip_address(host)
        rep.add(35, "url-ip", f"the link goes to a bare number ({host}) instead of a name")
        return rep
    except ValueError:
        pass
    if re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", host):
        rep.add(45, "url-ip", "the address is a number written in an unusual way to hide where it goes")
    if any(ord(c) > 127 for c in show):
        scripts = {unicodedata.name(c, "?").split()[0] for c in show if c.isalpha()}
        if len(scripts) > 1 or any(c in CONFUSABLE for c in show):
            rep.add(50, "url-lookalike-letters", f"the name {show} mixes foreign letters that look like ours (really {host if host.startswith('xn--') else show.encode('idna').decode() if len(show) < 60 else show})")
    who = imitates(host, own)
    if who:
        rep.add(45, "url-imitates", f"{show} imitates {who}, but it is a different site ({registered(show)})")
    reg = registered(host)
    if reg in SHORTENERS:
        rep.add(15, "url-short", f"{reg} hides where the link goes")
    if any(host == h or host.endswith("." + h) for h in FREE_HOSTS):
        rep.add(15, "url-free-host", f"the page is on a free hosting service ({reg}), where anybody can put up a page in minutes")
    if host.rsplit(".", 1)[-1] in RISKY_TLD:
        rep.add(10, "url-tld", f"names ending in .{host.rsplit('.', 1)[-1]} are cheap and often used for throw-away sites")
    if host.count(".") >= 4 and not who:
        rep.add(10, "url-long-name", f"very long name; the only part that counts is the end: {reg}")
    if p.scheme == "http" and re.search(r"(?i)log-?in|sign-?in|verify|secure|account|bank|pay", p.path + host):
        rep.add(10, "url-no-https", "a login or payment page without encryption")
    inner = re.search(r"(?i)[?&](url|next|redirect|u|goto|target|dest|continue|r)=(https?:?//[^&]+|//[^&]+)", unquote(p.query and "?" + p.query))
    if inner and registered(urlparse(inner.group(2) if "://" in inner.group(2) else "http:" + inner.group(2)).hostname or reg) != reg:
        rep.add(20, "url-hop", f"the link only passes through {reg}: it goes on to {urlparse(inner.group(2)).hostname or inner.group(2)[:60]}")
    if RUNS.search(p.path):
        rep.add(30, "url-program", "the link downloads a program")
    return rep


# ------------------------------------------------------------------------------------------------------------ messages
class _Body(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self.text, self._a, self._skip, self.hidden = [], [], [], None, False, 0
        self.password = False

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag in ("a", "area") and a.get("href"):
            self._a = [a["href"], ""]
            self.links.append(self._a)
        elif tag == "form":
            self.forms.append(a.get("action", ""))
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password = True
        elif tag in ("script", "style"):
            self._skip = True
        if re.search(r"(?i)font-size:\s*0|color:\s*#?f{3,6}\b[^;]*;\s*font-size:\s*1px", a.get("style", "")):
            self.hidden += 1

    def handle_endtag(self, tag):
        if tag == "a":
            self._a = None
        elif tag in ("script", "style"):
            self._skip = False

    def handle_data(self, data):
        if not self._skip:
            self.text.append(data)
            if self._a is not None:
                self._a[1] += data


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(" >") if "@" in addr else ""


def _attachments(msg, rep: Report):
    for part in msg.walk():
        name = part.get_filename()
        if not name:
            continue
        rep.attachments.append(name)
        if DOUBLE.search(name):
            rep.add(45, "file-double", f"the attachment '{name}' hides its real type behind a second ending")
        if re.search("[\u202a-\u202e\u2066-\u2069]", name):
            rep.add(60, "file-reversed", "the attachment's name contains a sign that turns the text around to hide its real type")
        if RUNS.search(name):
            rep.add(45, "file-program", f"the attachment '{name}' is a program or can start one")
        elif MACRO.search(name):
            rep.add(35, "file-macro", f"the attachment '{name}' is an Office file that can carry a program (macro)")
        elif WEB_FILE.search(name):
            data = part.get_payload(decode=True) or b""
            if re.search(rb"(?i)type=[\"']?password|atob\(|eval\(|unescape\(|document\.write|<script", data[:3_000_000]):
                rep.add(50, "file-web-login", f"the attachment '{name}' is a web page with a password box or hidden script")
            else:
                rep.add(20, "file-web", f"the attachment '{name}' is a web page, an unusual thing to send")
        elif ARCHIVE.search(name):
            data = part.get_payload(decode=True) or b""
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    inside = z.namelist()[:200]
                    locked = any(i.flag_bits & 1 for i in z.infolist()[:200])
                bad = [n for n in inside if RUNS.search(n) or MACRO.search(n) or DOUBLE.search(n)]
                if bad:
                    rep.add(50, "file-archive-program", f"the archive '{name}' contains a program: {bad[0][:60]}")
                if locked:
                    rep.add(30, "file-locked", f"the archive '{name}' is locked with a password, which keeps virus scanners out")
            except (zipfile.BadZipFile, OSError, ValueError):
                rep.notes.append(f"the archive '{name}' could not be read, so its content is unknown")


def analyse_email(raw: bytes, own: tuple = ()) -> Report:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    get = lambda h: str(msg.get(h, "") or "")                          # noqa: E731
    rep = Report(get("Subject")[:150] or "(no subject)")
    name, addr = parseaddr(get("From"))
    dom = _domain(addr)
    if not dom:
        rep.add(25, "from-missing", "there is no readable sender address")

    # what the receiving server found out: only the topmost header is written by the reader's own mail server
    results = [str(x) for x in msg.get_all("Authentication-Results", [])][:1]
    if results:
        res = results[0].lower()
        bad = [k for k in ("spf", "dkim", "dmarc") if re.search(rf"\b{k}\s*=\s*(fail|softfail|permerror)", res)]
        if "dmarc" in bad:
            rep.add(50, "auth-dmarc", f"the mail server found that this message does NOT come from {dom} (DMARC failed)")
        elif bad:
            rep.add(25, "auth-" + bad[0], f"the check of the sender's server failed ({', '.join(b.upper() for b in bad)})")
        elif not re.search(r"\bdmarc\s*=\s*pass", res) and not re.search(r"\b(dkim|spf)\s*=\s*pass", res):
            rep.add(10, "auth-none", "nothing proves where this message was sent from (no SPF, DKIM or DMARC pass)")
    else:
        rep.notes.append("The message has no Authentication-Results line, so the sender could not be confirmed (it may have been saved without its full headers).")

    who = imitates(dom, own) if dom else ""
    if who:
        rep.add(45, "from-imitates", f"the sender's domain {to_unicode(dom)} imitates {who}")
    if "@" in name and _domain(name) and registered(_domain(name)) != registered(dom):
        rep.add(40, "from-name-address", f"the name shows another address ({name.strip()[:60]}) than the real sender ({addr})")
    low = re.sub(r"[^a-z0-9]", "", name.lower())
    for brand, ds in BRANDS.items():
        if (brand in low if len(brand) >= 4 else re.search(rf"(?i)\b{brand}\b", name)) and dom and registered(to_unicode(dom)) not in {registered(d) for d in ds}:
            rep.add(40 if registered(dom) in FREEMAIL else 30, "from-brand", f"it calls itself '{name.strip()[:60]}' but was sent from {dom}, not from {ds[0]}")
            break
    for o in own:
        w = registered(o).split(".")[0]
        if len(w) >= 4 and w in low and registered(dom) != registered(o):
            rep.add(35, "from-own-name", f"it uses your organisation's name but was sent from {dom}")
    reply = [_domain(a) for _, a in getaddresses([get("Reply-To")]) if a]
    if reply and dom and registered(reply[0]) != registered(dom):
        rep.add(30 if registered(reply[0]) in FREEMAIL else 15, "reply-elsewhere", f"answers go to another domain ({reply[0]}) than the sender's ({dom})")
    back = _domain(parseaddr(get("Return-Path"))[1])
    if back and dom and registered(back) != registered(dom):
        rep.add(5, "return-elsewhere", f"it was sent through {registered(back)} (normal for newsletters)")

    html, plain = "", ""
    for part in msg.walk():
        if part.is_multipart() or part.get_filename():
            continue
        kind = part.get_content_type()
        if kind in ("text/html", "text/plain"):
            try:
                t = part.get_content()
            except (LookupError, ValueError, KeyError):
                t = (part.get_payload(decode=True) or b"").decode("latin-1")
            if kind == "text/html":
                html += t[:1_000_000]
            else:
                plain += t[:500_000]
    b = _Body()
    try:
        b.feed(html)
        b.close()
    except Exception:  # noqa: BLE001 - broken HTML is normal in junk mail; what was read so far still counts
        rep.notes.append("Part of the message's HTML could not be read.")
    text = " ".join(b.text) + " " + plain
    urls = [(h, t) for h, t in b.links if not h.lower().startswith(("mailto:", "tel:", "#", "cid:"))]
    urls += [(u, "") for u in re.findall(r"https?://[^\s<>\"')\]]+", plain)]
    for h, t in urls[:80]:
        rep.links.append(h[:300])
        analyse_url(h, own, rep)
        m = re.search(r"(?i)\b(?:https?://)?((?:[\w\-]+\.)+[a-z]{2,12})(?:[/:?]|\b)", t.strip()) if t else None
        try:
            real = urlparse(h).hostname or ""
        except ValueError:
            real = ""
        if m and real and not re.search(r"(?i)\.(pdf|docx?|xlsx?|jpg|png|zip|html?)$", m.group(1)) and registered(m.group(1)) != registered(real):
            rep.add(45, "link-mismatch", f"a link shows '{m.group(1)[:60]}' but goes to {real}")
    if b.password or b.forms:
        rep.add(45 if b.password else 25, "form-inside", "the message itself contains a form" + (" with a password box" if b.password else ""))
    if b.hidden >= 3:
        rep.add(10, "hidden-text", "it contains invisible text, a trick to get past spam filters")
    hits = [why for rx, why in PRESSURE if rx.search(text) or rx.search(rep.subject)]
    for why in hits:
        rep.add(10, "pressure-" + str([w for _, w in PRESSURE].index(why)), why)
    _attachments(msg, rep)
    if not text.strip() and re.search(r"(?i)<img", html):
        rep.add(15, "picture-only", "the message is one picture without text, a trick to get past filters. A QR code in it was NOT read")
    return rep


# ------------------------------------------------------------------------------------------------------------ names that look like yours
KEYS = {"q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij", "i": "uok", "o": "ipl", "p": "ol", "a": "qsz", "s": "adwx", "d": "sfec", "f": "dgrv", "g": "fhtb", "h": "gjyn", "j": "hkum", "k": "jli", "l": "kop",
        "z": "xas", "x": "zcs", "c": "xvd", "v": "cbf", "b": "vng", "n": "bmh", "m": "nj"}


def variants(domain: str) -> dict[str, str]:
    """{name: trick}: at most about 500 names that look like `domain`."""
    reg = bare(domain)
    word, _, tail = reg.partition(".")
    out: dict[str, str] = {}

    def put(w, trick, t=tail):
        n = f"{w}.{t}"
        if n != reg and re.fullmatch(r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?", w) and n not in out:
            out[n] = trick
    for i, c in enumerate(word):
        put(word[:i] + word[i + 1:], "a letter is missing")
        put(word[:i] + c + word[i:], "a letter is doubled")
        if i + 1 < len(word):
            put(word[:i] + word[i + 1] + c + word[i + 2:], "two letters are swapped")
            put(word[:i + 1] + "-" + word[i + 1:], "a hyphen was added")
        for k in KEYS.get(c, ""):
            put(word[:i] + k + word[i + 1:], "a neighbouring key")
    for a, b in list(SWAPS.items()) + [("m", "rn"), ("w", "vv"), ("d", "cl"), ("o", "0"), ("l", "1"), ("i", "1"), ("i", "l"), ("l", "i"), ("e", "3"), ("s", "5"), ("a", "4")]:
        for m in re.finditer(re.escape(a), word):
            put(word[:m.start()] + b + word[m.end():], f"'{b}' looks like '{a}'")
    for t in ("com", "net", "org", "my", "com.my", "co", "info", "online", "site", "top", "xyz", "shop", "app", "live", "click"):
        put(word, "another ending", t)
    for x in ("login", "secure", "verify", "account", "support", "my", "portal", "online", "help", "pay"):
        put(f"{word}-{x}", "an extra word")
        put(f"{x}-{word}", "an extra word")
        put(word + x, "an extra word")
    for c, k in (("a", "а"), ("e", "е"), ("o", "о"), ("p", "р"), ("c", "с"), ("i", "і")):
        if c in word:
            try:
                out.setdefault(f"{word.replace(c, k, 1)}.{tail}".encode("idna").decode(), "a foreign letter that looks the same")
            except UnicodeError:
                pass
    return dict(list(out.items())[:500])


def bare(domain: str) -> str:
    d = domain.strip().lower()
    return registered((urlparse(d if "://" in d else "http://" + d).hostname or d))


def _dns(name: str) -> dict:
    import dns.exception
    import dns.resolver
    res = dns.resolver.Resolver()
    res.lifetime = 5
    out = {}
    for kind in ("A", "MX"):
        try:
            out[kind] = [str(r).split()[-1].rstrip(".") for r in res.resolve(name, kind)][:4]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass
        except dns.resolver.NoNameservers:
            out["error"] = "no answer"
        except dns.exception.DNSException as e:
            out["error"] = type(e).__name__
    return out


def lookalikes(domain: str, lookup=_dns, workers: int = 24) -> tuple[list[dict], str]:
    """Which look-alike names exist. DNS questions only: no look-alike site is visited."""
    from concurrent.futures import ThreadPoolExecutor
    names = variants(domain)
    with ThreadPoolExecutor(workers) as ex:
        ans = dict(zip(names, ex.map(lookup, names)))
    own = lookup(bare(domain))
    failed = sum("error" in a and not (a.get("A") or a.get("MX")) for a in ans.values())
    hits = []
    for n, a in ans.items():
        if not (a.get("A") or a.get("MX")):
            continue
        same = bool(set(a.get("A", [])) & set(own.get("A", [])))
        hits.append({"name": n, "shown_as": to_unicode(n), "trick": names[n], "web": a.get("A", []), "mail": a.get("MX", []), "probably_yours": same,
                     "risk": "low" if same else "high" if a.get("MX") else "medium"})
    hits.sort(key=lambda h: ({"high": 0, "medium": 1, "low": 2}[h["risk"]], h["name"]))
    note = f"{len(names)} look-alike names asked, {len(hits)} exist" + (f"; {failed} NOT answered, so unknown" if failed else "")
    return hits, note


# ------------------------------------------------------------------------------------------------------------ on a scanned site
def page_signs(url: str, html: str) -> list[tuple]:
    """Signs that a page on the scanned site is itself a phishing page (a hacked site often hosts one). [(rule, title, evidence)]"""
    from .modules.crawler import parse_html
    host = urlparse(url).hostname or ""
    out = []
    p = parse_html(html[:600_000])
    for f in p.forms:
        if not any(x["type"] == "password" for x in f["inputs"]):
            continue
        try:
            to = urlparse(f["action"]).hostname or ""
        except ValueError:
            continue
        if to and registered(to) != registered(host):
            out.append(("phish:password-sent-away", f"A password typed on this page is sent to another site ({to})", f"The form with a password box posts to {to}, not to {host}."))
        title = re.sub(r"[^a-z0-9]", "", p.title.lower())
        for brand, ds in BRANDS.items():
            if len(brand) >= 5 and brand in title and registered(host) not in {registered(d) for d in ds}:
                out.append(("phish:brand-login", f"A login page that calls itself '{p.title[:60]}' is on a site that is not {ds[0]}", f"Title and password box imitate {brand}; the host is {host}."))
                break
    return out
