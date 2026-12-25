"""Stolen and guessable passwords.

Two questions, both answered without giving a password away:
  * Is this password in a known leak?  The Pwned Passwords service is asked with the first 5 characters of the password's SHA-1 fingerprint only. It answers with some hundreds of
    fingerprints that start the same way, padded so that not even the size tells anything, and the comparison happens on this computer.
  * Is it easy to guess?  A list of the most used passwords and a few habits (name + year, keyboard rows, repeated signs) are checked offline.

A password is never printed, stored, logged or put in a report. What this can NOT tell: which person or site a leaked password came from, and leaks that nobody has published."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

RANGE_URL = "https://api.pwnedpasswords.com/range/"
UA = "AEGIS-Defender password check"

# the passwords that top every published leak statistic, plus common Malaysian ones; lower case
COMMON = frozenset("""123456 123456789 12345678 12345 1234567 1234567890 password password1 password123 passw0rd p@ssw0rd p@ssword qwerty qwerty123 qwertyuiop 1q2w3e4r 1q2w3e4r5t 1qaz2wsx
qazwsx qwer1234 asdfgh asdfghjkl zxcvbn zxcvbnm abc123 abcd1234 a123456 a12345678 aa123456 111111 000000 123123 121212 112233 123321 654321 666666 777777 888888 999999 11111111
00000000 88888888 987654321 1234 0123456789 admin admin123 admin1234 administrator root toor letmein welcome welcome1 welcome123 login guest test test123 user user123 changeme
default secret master iloveyou iloveyou1 iloveu lovely princess sunshine monkey dragon football baseball basketball superman batman pokemon naruto shadow michael jordan jordan23
liverpool chelsea arsenal manchester barcelona realmadrid computer internet samsung google facebook whatsapp trustno1 starwars freedom whatever hello hello123 charlie donald
flower ashley nicole jessica michelle daniel andrew matthew jennifer killer pepper ginger cookie summer winter spring autumn hunter soccer hockey ranger buster thomas robert
access access14 mustang corvette ferrari mercedes merlin matrix phoenix cheese banana orange purple yellow maggie bailey q1w2e3r4 zaq12wsx qwe123 asd123 zxc123 987654 159753 147258369
password12 password! password1! passw0rd! p@ssw0rd1 p@ssw0rd123 qwerty1 qwerty12 abc12345 abcdef abcdefg abcdefgh 1a2b3c4d temp temp123 pass pass123 pass1234 demo oracle mysql
malaysia malaysia123 merdeka selangor melaka johor penang sabah sarawak kualalumpur sayang sayangku rahsia katalaluan bismillah alhamdulillah harimau sekolah sekolah123 cikgu cikgu123
guru123 pelajar pelajar123 murid123 kelas123 smk12345 sayang123 cintaku cinta123 kucing kucing123 maybank maybank2u cimbclicks""".split())
ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "abcdefghijklmnopqrstuvwxyz")
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})


@dataclass
class Verdict:
    label: str                       # who or which line it belongs to, never the password
    leaked: int | None               # how often it appears in known leaks; None = not checked
    weak: list[str]                  # reasons in plain words

    @property
    def bad(self) -> bool:
        return bool(self.leaked) or bool(self.weak)

    def line(self) -> str:
        if self.leaked:
            why = [f"found {self.leaked:,} times in published leaks"] + self.weak
        elif self.leaked is None:
            why = self.weak + ["leak list NOT checked"]
        else:
            why = self.weak or ["not in the published leaks, no guessable habit found"]
        return f"{'CHANGE IT' if self.bad else 'ok       '}  {self.label}: " + "; ".join(why)


def fingerprint(pw: str) -> str:
    return hashlib.sha1(pw.encode("utf-8"), usedforsecurity=False).hexdigest().upper()      # the leak service's own format, not used to protect anything


def weak_reasons(pw: str, words: tuple = ()) -> list[str]:
    """Guessable habits. `words`: names an attacker would try first (user name, school or company name)."""
    out, low = [], pw.lower()
    plain = low.translate(LEET)
    core = re.sub(r"[\W_\d]+$", "", low)
    if low in COMMON or plain in COMMON:
        out.append("one of the most used passwords")
    elif len(core) >= 4 and core in COMMON and len(low) - len(core) <= 6:
        out.append("a very common password with something added at the end")
    if len(pw) < 8:
        out.append("shorter than 8 characters")
    if pw and len(set(low)) <= 2:
        out.append("the same one or two signs repeated")
    if len(low) >= 5 and any(low in r + r or low in (r + r)[::-1] for r in ROWS):
        out.append("a row on the keyboard or in the alphabet")
    for w in words:
        w = re.sub(r"[^a-z0-9]", "", str(w).lower())
        if len(w) >= 4 and (w in re.sub(r"[^a-z0-9]", "", low) or w in plain):
            out.append("contains the name of the user or the organisation")
            break
    if re.fullmatch(r"(?:0?[1-9]|[12]\d|3[01])(?:0?[1-9]|1[0-2])(?:19|20)?\d\d", pw):
        out.append("looks like a date of birth")
    return out


def parse_range(text: str, suffix: str) -> int:
    """How often the fingerprint's remaining 35 characters appear in the service's answer. Padding lines carry the count 0."""
    for ln in text.splitlines():
        a, _, n = ln.strip().partition(":")
        if a.upper() == suffix:
            return int(n) if n.isdigit() else 0
    return 0


class LeakCheck:
    """Asks the leak service, one request per 5-character prefix. `get(url) -> text` can be replaced (tests, or a downloaded copy of the list)."""
    def __init__(self, get=None):
        self.get = get or self._http
        self.cache: dict[str, str] = {}

    @staticmethod
    def _http(url: str) -> str:
        import httpx
        r = httpx.get(url, headers={"Add-Padding": "true", "User-Agent": UA}, timeout=15)
        r.raise_for_status()
        return r.text

    def count(self, pw: str) -> int:
        h = fingerprint(pw)
        pre, rest = h[:5], h[5:]
        if pre not in self.cache:
            self.cache[pre] = self.get(RANGE_URL + pre)
        return parse_range(self.cache[pre], rest)


def check(items: list[tuple], leaks: LeakCheck | None, words: tuple = ()) -> tuple[list[Verdict], str]:
    """items: [(label, password)]. Returns the verdicts and a note about what could not be checked."""
    out, note = [], ""
    for label, pw in items:
        n = None
        if leaks and not note:
            try:
                n = leaks.count(pw)
            except Exception as e:  # noqa: BLE001 - offline or blocked: the offline part still counts, and the reader is told
                note = f"The leak service could not be reached ({type(e).__name__}). Only the offline checks were done, so 'ok' does not mean 'not leaked'."
        out.append(Verdict(label, n, weak_reasons(pw, words + ((label,) if label and not label.startswith("line ") else ()))))
    return out, note


def reused(items: list[tuple]) -> list[list[str]]:
    """Groups of labels that share one password: one leak then opens all of them."""
    by: dict[str, list] = {}
    for label, pw in items:
        by.setdefault(fingerprint(pw), []).append(label)
    return [v for v in by.values() if len(v) > 1]


def read_list(text: str) -> list[tuple]:
    """A text file with one password per line, or `name,password` / `name:password`, or a browser's CSV export (columns name, url, username, password)."""
    import csv
    import io
    lines = [x for x in text.splitlines() if x.strip()]
    if lines and re.search(r"(?i)(^|,)\"?password\"?(,|$)", lines[0]):
        out = []
        for i, row in enumerate(csv.DictReader(io.StringIO("\n".join(lines))), 2):
            row = {(k or "").strip().lower(): v or "" for k, v in row.items() if isinstance(v, str)}
            if row.get("password"):
                out.append((" / ".join(x for x in (row.get("name") or row.get("url"), row.get("username")) if x) or f"line {i}", row["password"]))
        return out
    out = []
    for i, ln in enumerate(lines, 1):
        m = re.match(r"([^,:\s]{1,80})[,:](.+)$", ln)
        out.append((m.group(1), m.group(2).strip()) if m else (f"line {i}", ln.strip()))
    return out


# ------------------------------------------------------------------------------------------------------------ on a web site
DUMP_LINE = re.compile(r"(?m)^[\"']?[\w.+\-]{1,60}@[\w\-]+(?:\.[\w\-]+)+[\"']?\s*[:;,|\t]\s*[\"']?(\S{4,100}?)[\"']?\s*(?:[,;|].*)?$")
HASHED = re.compile(r"^(\$2[aby]\$|\$argon2|\$[156]\$|[0-9a-fA-F]{32}$|[0-9a-fA-F]{40}$|[0-9a-fA-F]{64}$)")


def dump_lines(text: str) -> tuple[int, int]:
    """(lines that look like `e-mail:password`, how many of them hold a password hash). Used on pages a site serves; the lines themselves are never kept."""
    vals = [v for v in DUMP_LINE.findall(text[:2_000_000]) if not re.fullmatch(r"[\d.\-/ ]+|https?://.*|[A-Za-z]+", v) or HASHED.match(v)]
    return len(vals), sum(bool(HASHED.match(v)) for v in vals)
