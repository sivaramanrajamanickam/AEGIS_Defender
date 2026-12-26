"""Is this file dangerous? Looks at a file without ever running, opening or unpacking it to disk.

Looked at on this computer:
  * the real type against the name (invoice.pdf.exe, a "picture" that is a program or holds PHP)
  * programs inside documents: Office macros, PDF scripts, scripts in SVG pictures, programs and tricky names inside ZIP files
  * back doors, miners and card stealers (the same signs as `aegis malware-scan`)
  * packed or scrambled content

Asked outside, only when a free key is set: VirusTotal and MalwareBazaar. They get the FINGERPRINT (SHA-256) of the file, never the file itself and never its name.
"Not known there" does not mean clean: a file that was made for you alone is known to nobody."""
from __future__ import annotations

import base64
import hashlib
import io
import math
import os
import re
import time
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding, Verification as V
from .modules import malware

VT = "https://www.virustotal.com/api/v3"
BAZAAR = "https://mb-api.abuse.ch/api/v1/"
URLHAUS = "https://urlhaus-api.abuse.ch/v1/url/"
MAX_READ = 50_000_000
MAX_ASK = 40                                  # the free VirusTotal key is meant for small numbers; one question every 15 seconds
PAUSE = 15.0

MAGIC = [(b"MZ", "Windows program"), (b"\x7fELF", "Linux program"), (b"\xcf\xfa\xed\xfe", "Mac program"), (b"\xca\xfe\xba\xbe", "Java or Mac program"), (b"PK\x03\x04", "ZIP"), (b"%PDF", "PDF"), (b"\x89PNG", "PNG picture"),
         (b"\xff\xd8\xff", "JPEG picture"), (b"GIF8", "GIF picture"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "old Office document"), (b"Rar!", "RAR"), (b"7z\xbc\xaf\x27\x1c", "7-Zip"), (b"\x1f\x8b", "GZIP"),
         (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut"), (b"#!", "script"), (b"<?php", "PHP script"), (b"{\\rtf", "RTF document"), (b"ITSF", "Windows help file")]
PROGRAM = {"Windows program", "Linux program", "Mac program", "Java or Mac program", "Windows shortcut", "Windows help file"}
RUNS = {".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".msi", ".lnk", ".jar", ".pif", ".cpl", ".dll", ".chm", ".reg", ".iso", ".img", ".apk", ".sh", ".elf", ".php", ".phtml", ".phar", ".jsp", ".aspx"}
CALM = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".gif", ".txt", ".csv", ".zip", ".mp4", ".mp3", ".webp", ".ico", ".bmp"}
PICTURE = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".ico", ".bmp"}
SCRIPT_BAD = [("downloads and starts something", re.compile(rb"(?i)(downloadstring|downloadfile|invoke-webrequest|\biwr\b|bitsadmin|certutil[^\n]{0,40}-urlcache|urldownloadtofile|msxml2\.xmlhttp)")),
              ("hides its command", re.compile(rb"(?i)(-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|-windowstyle\s+hidden|\biex\b|invoke-expression)")),
              ("switches protection off", re.compile(rb"(?i)(set-mppreference[^\n]{0,60}disable|vssadmin[^\n]{0,20}delete\s+shadows|wbadmin\s+delete|bcdedit[^\n]{0,60}recoveryenabled\s+no|amsiutils)")),
              ("starts itself again after every restart", re.compile(rb"(?i)(currentversion\\+run\b|schtasks[^\n]{0,20}/create|new-scheduledtask)"))]


@dataclass
class Result:
    name: str
    size: int = 0
    sha256: str = ""
    kind: str = "unknown"
    signs: list[tuple[int, str, str]] = field(default_factory=list)      # weight, rule, plain sentence
    asked: dict[str, str] = field(default_factory=dict)                  # service -> answer
    known_bad: bool = False
    note: str = ""

    @property
    def verdict(self) -> str:
        n = sum(w for w, _, _ in self.signs)
        return "NOT ASSESSED" if self.note and not self.sha256 else "DANGEROUS" if self.known_bad or n >= 6 else "SUSPICIOUS" if n >= 2 else "no signs found"


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())


def kind_of(b: bytes) -> str:
    for m, k in MAGIC:
        if b.startswith(m):
            return k
    if b[:4] == b"RIFF" and b[8:12] == b"WEBP":
        return "WEBP picture"
    head = b[:4096]
    if re.match(rb"(?is)\s*(?:<\?xml[^>]*>\s*)?(?:<!--.*?-->\s*)*(?:<!doctype svg[^>]*>\s*)?<svg", head):
        return "SVG picture"
    if re.match(rb"(?is)\s*<(?:!doctype html|html)", head):
        return "web page"
    return "text" if head and b"\0" not in head else "unknown"


def look(name: str, b: bytes, inside: bool = False) -> Result:
    """Everything that can be said from the bytes alone."""
    r = Result(name, len(b), hashlib.sha256(b).hexdigest(), kind_of(b))
    low = name.lower()
    ext, parts = os.path.splitext(low)[1], low.rsplit("/", 1)[-1].split(".")

    if r.sha256 in malware.own_files():
        r.kind = "part of AEGIS"
        return r

    def sign(w, rule, text):
        r.signs.append((w, rule, text))
    if b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR" in b[:200]:
        sign(6, "eicar", "this is the harmless test file for virus scanners (EICAR)")
    if len(parts) > 2 and "." + parts[-1] in RUNS and "." + parts[-2] in CALM:
        sign(4, "double-ending", f"the name pretends to be a .{parts[-2]} file, but Windows runs it as .{parts[-1]}")
    if re.search("[\u202a-\u202e\u2066-\u2069]", name):
        sign(5, "turned-name", "the name holds an invisible sign that writes the ending backwards")
    if r.kind in PROGRAM and ext in CALM:
        sign(6, "wrong-type", f"it is a {r.kind}, although the name ends in {ext}")
    elif ext in PICTURE and r.kind in ("text", "web page", "PHP script", "script", "ZIP"):
        sign(3, "wrong-type", f"it is named like a picture, but its content is: {r.kind}")
    if ext in PICTURE and re.search(rb"<\?php|<\?=\s*[$`]|<%@\s*page|eval\s*\(\s*\$_", b):
        sign(6, "code-in-picture", "program code is hidden inside a picture (typical back door)")
    if r.kind == "SVG picture" and re.search(rb"(?i)<script|\son\w+\s*=|javascript:", b):
        sign(3, "svg-script", "the picture runs a script when it is opened in a browser")
    if r.kind == "PDF":
        raw = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), b)
        js, start, launch = re.search(rb"/(?:JavaScript|JS)\b", raw), re.search(rb"/(?:OpenAction|AA)\b", raw), re.search(rb"/Launch\b", raw)
        if launch:
            sign(4, "pdf-launch", "the PDF asks to start another program")
        if js:
            sign(3 if start else 2, "pdf-script", "the PDF holds a script" + (" that starts by itself" if start else ""))
        if re.search(rb"/EmbeddedFile\b", raw):
            sign(1, "pdf-attachment", "the PDF carries another file inside")
    if r.kind == "old Office document" and re.search(rb"V\0B\0A|_VBA_PROJECT|Attribut", b):
        sign(3, "macro", "the document holds a macro (a small program)")
    if r.kind == "ZIP":
        _zip(r, b, ext, sign, inside)
    if r.kind in ("text", "script", "PHP script", "web page") or ext in RUNS - {".exe", ".dll", ".msi", ".jar", ".apk"}:
        if ext in (".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".sh", ".py", ".txt", "") or r.kind == "script":
            hits = [t for t, rx in SCRIPT_BAD if rx.search(b)]
            for t in hits if len(hits) > 1 or ext not in (".py", ".txt", ".js", "") else []:         # ordinary programs download things too: there one sign alone says nothing
                sign(3, "script-behaviour", "the script " + t)
        if ext in malware.SCAN_EXT:
            text = b[:malware.MAX_BYTES].decode("utf-8", "ignore")
            for sid, title, rx, sev in malware.FILE_SIGS:
                if (sid.startswith("htaccess") and ext != ".htaccess") or (sid.startswith("php-") and ext in (".js", ".html", ".htm")) or (sid.startswith("js-") and ext not in (".js", ".html", ".htm", ".php", ".phtml")):
                    continue
                if rx.search(text):
                    sign({"critical": 6, "high": 4, "medium": 2}.get(sev, 1), sid, title if title[1:2].isupper() else title[0].lower() + title[1:])
    if r.kind == "Windows program":
        if entropy(b[:4_000_000]) > 7.4:
            sign(2, "packed", "the program is packed or scrambled, so its content cannot be read (also done by some honest makers)")
        if re.search(rb"UPX[012!]", b[:4096]):
            sign(1, "packed-upx", "the program is packed with UPX")
    return r


def _zip(r: Result, b: bytes, ext: str, sign, inside: bool):
    try:
        z = zipfile.ZipFile(io.BytesIO(b))
        names = z.infolist()[:5000]
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        sign(1, "broken-zip", "the archive is damaged or built in an unusual way")
        return
    files = [i.filename for i in names]
    if any(n == "[Content_Types].xml" for n in files):
        r.kind = "Office document"
        if any(n.lower().endswith("vbaproject.bin") for n in files):
            sign(3, "macro", "the document holds a macro (a small program)")
        for i in names:
            if i.filename.endswith("settings.xml.rels") and i.file_size < 200_000 and re.search(rb"attachedTemplate[^>]+Target=\"https?:", z.read(i)):
                sign(4, "remote-template", "the document loads its template, and with it perhaps a macro, from the internet")
        return
    if any(n == "META-INF/MANIFEST.MF" for n in files):
        r.kind = "Android app" if "AndroidManifest.xml" in files else "Java program"
        return
    progs = [n for n in files if os.path.splitext(n.lower())[1] in RUNS - {".js", ".php", ".sh"}]
    if progs:
        sign(2, "program-in-zip", f"the archive holds a program: {', '.join(progs[:3])[:120]}")
    if any(i.flag_bits & 1 for i in names):
        sign(2, "locked-zip", "the archive has a password, so virus scanners cannot look inside")
    if any(n.startswith(("/", "\\")) or ".." in re.split(r"[/\\]", n) for n in files):
        sign(5, "zip-slip", "a name in the archive tries to write outside the folder it is unpacked in")
    if sum(i.file_size for i in names) > 200 * max(1, len(b)) and sum(i.file_size for i in names) > 500_000_000:
        sign(3, "zip-bomb", "the archive grows to an enormous size when it is unpacked")
    if not inside:
        for i in names[:200]:
            if not i.flag_bits & 1 and 0 < i.file_size <= 5_000_000 and not i.is_dir():
                try:
                    x = look(i.filename, z.read(i), inside=True)
                except (RuntimeError, zipfile.BadZipFile, NotImplementedError, OSError, ValueError, EOFError):
                    continue
                for w, rule, text in x.signs:
                    if w >= 3:
                        sign(w, rule, f"inside, {i.filename[-60:]}: {text}")


# ------------------------------------------------------------------ asking others: only the fingerprint
def _client():
    import httpx
    return httpx.Client(timeout=25, headers={"User-Agent": "AEGIS-Defender file check"})


def ask_virustotal(kind: str, what: str, key: str, client) -> tuple[bool, str]:
    """kind: files (SHA-256) or urls (address). Returns (bad, answer)."""
    ident = what if kind == "files" else base64.urlsafe_b64encode(what.encode()).decode().rstrip("=")
    r = client.get(f"{VT}/{kind}/{ident}", headers={"x-apikey": key})
    if r.status_code == 404:
        return False, "not known there (that does not mean clean)"
    if r.status_code in (401, 403):
        return False, "NOT ASKED: the key was refused"
    if r.status_code == 429:
        return False, "NOT ASKED: the free limit is used up, try again later"
    r.raise_for_status()
    s = r.json()["data"]["attributes"].get("last_analysis_stats") or {}
    bad, odd, n = s.get("malicious", 0), s.get("suspicious", 0), sum(s.values())
    return bad >= 3, f"{bad} of {n} scanners call it harmful" + (f", {odd} suspicious" if odd else "") + (" (one or two are often a false alarm)" if 0 < bad < 3 else "")


def ask_bazaar(sha: str, key: str, client) -> tuple[bool, str]:
    r = client.post(BAZAAR, data={"query": "get_info", "hash": sha}, headers={"Auth-Key": key})
    if r.status_code in (401, 403):
        return False, "NOT ASKED: the key was refused"
    r.raise_for_status()
    d = r.json()
    st = d.get("query_status")
    if st == "ok":
        x = (d.get("data") or [{}])[0]
        return True, f"known malware{': ' + str(x['signature']) if x.get('signature') else ''}, first seen {x.get('first_seen', '?')}"
    return False, "not known there (that does not mean clean)" if st == "hash_not_found" else f"NOT ANSWERED: {st}"


def ask_urlhaus(url: str, key: str, client) -> tuple[bool, str]:
    r = client.post(URLHAUS, data={"url": url}, headers={"Auth-Key": key})
    if r.status_code in (401, 403):
        return False, "NOT ASKED: the key was refused"
    r.raise_for_status()
    d = r.json()
    if d.get("query_status") == "ok":
        return True, f"known for spreading malware ({d.get('threat', '?')}, {d.get('url_status', '?')})"
    return False, "not known there (that does not mean clean)"


def keys() -> tuple[str, str]:
    return os.environ.get("AEGIS_VT_KEY", "").strip(), os.environ.get("AEGIS_ABUSECH_KEY", "").strip()


def ask(results: list[Result], vt: str = "", bz: str = "", client=None, pause: float = PAUSE) -> str:
    """Adds what VirusTotal and MalwareBazaar know. Returns one sentence on what was not asked."""
    if not (vt or bz):
        return "VirusTotal and MalwareBazaar were NOT asked: set AEGIS_VT_KEY and AEGIS_ABUSECH_KEY (both free)"
    todo = [r for r in results if r.sha256 and (r.signs or len(results) <= 4 or r.kind in PROGRAM)]
    todo.sort(key=lambda r: -sum(w for w, _, _ in r.signs))
    own = client is None
    client = client or _client()
    try:
        for i, r in enumerate(todo[:MAX_ASK]):
            if i and vt:
                time.sleep(pause)
            for name, on, fn in (("VirusTotal", vt, lambda: ask_virustotal("files", r.sha256, vt, client)), ("MalwareBazaar", bz, lambda: ask_bazaar(r.sha256, bz, client))):
                if on:
                    try:
                        bad, r.asked[name] = fn()
                        r.known_bad |= bad
                    except Exception as e:  # noqa: BLE001 - said in the result, never hidden
                        r.asked[name] = f"NOT ANSWERED: {type(e).__name__}"
    finally:
        if own:
            client.close()
    left = len(todo) - MAX_ASK
    return (f"{left} more files were NOT asked about (limit {MAX_ASK} per run)" if left > 0 else "") or ("" if vt and bz else f"{'MalwareBazaar' if vt else 'VirusTotal'} was NOT asked: no key set")


def check(path: str, limit: int = 20_000) -> tuple[list[Result], list[str]]:
    """Every file under `path` (or that one file). Second value: what was left out."""
    p = Path(path)
    if not p.exists():
        raise ValueError(f"not found: {path}")
    out, left, n = [], [], 0
    for f in [p] if p.is_file() else sorted(p.rglob("*")):
        if f.is_symlink() or not f.is_file():
            continue
        n += 1
        if n > limit:
            left.append(f"only the first {limit} files were read")
            break
        name = f.name if p.is_file() else f.relative_to(p).as_posix()
        try:
            if f.stat().st_size > MAX_READ:
                left.append(f"{name}: larger than {MAX_READ // 1_000_000} MB, not read")
                continue
            out.append(look(name, f.read_bytes()))
        except OSError as e:
            left.append(f"{name}: cannot be read ({type(e).__name__})")
    return out, left


def findings(results: list[Result], asset: str) -> list[Finding]:
    out = []
    for r in results:
        if r.verdict not in ("DANGEROUS", "SUSPICIOUS"):
            continue
        bad = r.verdict == "DANGEROUS"
        out.append(Finding(title=f"{'Dangerous' if bad else 'Suspicious'} file: {r.name[-100:]}", category="malware-indicator", severity="critical" if bad else "medium", asset=asset, url=r.name, source="aegis-file", rule_id=f"file:{'dangerous' if bad else 'suspicious'}:{r.name}",
                           evidence="; ".join([t for _, _, t in r.signs][:6] + [f"{k}: {v}" for k, v in r.asked.items()]) + f". SHA-256 {r.sha256}", confidence="high" if r.known_bad else "medium",
                           verification=V.CONFIRMED.value if r.known_bad else V.LIKELY.value if bad else V.NEEDS_MANUAL.value, cwe=["CWE-506"], impact="Opening or running it may hand over the computer or the website.",
                           remediation="Do not open it. If it lies on a web server: keep a copy for the investigation, take it out of the site, find out how it got there and change the passwords. If it came by mail: delete it and warn the others who got it."))
    return out


def text(r: Result) -> str:
    return "\n".join([f"{r.verdict}: {r.name}  ({r.kind}, {r.size:,} bytes)", f"  fingerprint {r.sha256}"] + [f"  - {t}" for _, _, t in sorted(r.signs, reverse=True)] + [f"  - {k}: {v}" for k, v in r.asked.items()])
