"""Has somebody already been inside? Reads the log files of a web server and looks for the traces of a break-in.

  * attack attempts, and which of them the server ANSWERED normally instead of refusing
  * secret files that were handed out (.env, database copies, .git)
  * password guessing, and above all a login that worked right after many wrong ones
  * somebody copying data: many record numbers in a row, or unusually much from the data addresses
  * scripts (not browsers) calling addresses that change data
  * calls to program files in upload folders (typical for a planted back door)
  * holes in the log, because intruders delete traces

Reads: Apache and Nginx access logs, IIS (W3C), JSON lines (Caddy, Vercel and others), Linux sign-in logs (auth.log), also .gz. Nothing leaves this computer.
A log is a list of doors that were knocked on. It never holds what was typed into a form, so a clean result is no proof that nothing happened."""
from __future__ import annotations

import gzip
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_plus

from .models import Finding, Verification as V

COMBINED = re.compile(r'^(?:\S+:\d+ )?(?P<ip>[0-9a-fA-F.:]{3,45})(?:, [^\[]*)? \S+ (?P<user>.+?) \[(?P<t>[^\]]+)\] "(?P<req>(?:[^"\\]|\\.)*)" (?P<st>\d{3}) (?P<n>\d+|-)(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?')
SSH = re.compile(r"sshd(?:-session)?\[\d+\]: (?P<what>Failed|Accepted) (?P<how>\S+) for (?:invalid user )?(?P<user>\S*) from (?P<ip>[0-9a-fA-F.:]+)")
ISO = re.compile(r"^(\d{4}-\d\d-\d\dT\S+)|^(\w{3}\s+\d+ \d\d:\d\d:\d\d)")

ATTACKS = [
    ("sql", "SQL injection", re.compile(r"""(?i)union(?:\s|/\*.*?\*/)+(?:all\s+)?select|'\s*(?:or|and)\s+['"\d(]|\bsleep\(\s*\d|benchmark\(|information_schema|waitfor\s+delay|pg_sleep|xp_cmdshell|extractvalue\(|updatexml\(""")),
    ("traversal", "reading files outside the site", re.compile(r"(?i)(?:\.\.[/\\]){2,}|/etc/passwd|win\.ini|/proc/self/|php://(?:filter|input)|file:///")),
    ("command", "running commands", re.compile(r"(?i)(?:[;|`]|\$\(|&&)\s*(?:cat|id|whoami|wget|curl|bash|sh|nc|powershell|ping|uname)\b|/bin/(?:ba)?sh|cmd\.exe|\$\{jndi:|allow_url_include|%\{.*?#")),
    ("script", "script injection (XSS)", re.compile(r"(?i)<script|javascript:[^/]|onerror\s*=|onload\s*=|<svg|<img[^>]+src")),
    ("template", "template injection", re.compile(r"\{\{\s*\d+\s*\*\s*\d+|\$\{\s*\d+\s*\*\s*\d+|__proto__|constructor\[")),
]
SECRET = re.compile(r"(?i)/\.(?:env|git/|svn/|aws/|ssh/|htpasswd|DS_Store)|/(?:wp-config|configuration|config|database|settings)\.(?:php|js|json|yml|yaml)?\.?(?:bak|old|save|orig|swp|txt|~)|/id_rsa|\.(?:sql|sqlite3?|mdb|dump|bak|pem|key|pfx)(?:\.(?:gz|zip))?$|/(?:backup|dump|db|site|www|database)[\w.-]*\.(?:zip|tar|gz|tgz|rar|7z)$")
TOOL = re.compile(r"(?i)sqlmap|nikto|nuclei|wpscan|dirbuster|gobuster|ffuf|feroxbuster|masscan|zgrab|acunetix|nessus|openvas|hydra|havij|\bzap\b|burp|whatweb|nmap")
SCRIPTED = re.compile(r"(?i)^(?:python|curl|wget|go-http|java/|okhttp|libwww|httpie|axios|node|php|ruby|perl|postman|insomnia|powershell|aiohttp|scrapy)|^-?$|python-requests|python-urllib")
LOGIN = re.compile(r"(?i)/(?:api/)?(?:auth(?:/(?:login|signin|callback/credentials))?|login|log-in|signin|sign-in|session|wp-login\.php|xmlrpc\.php|token|user/login|admin/login|administrator(?:/index\.php)?)(?:\.(?:php|aspx?|jsp))?/?$")
DATA = re.compile(r"(?i)/api/|/graphql|\.json$|/export|/report|\.csv$|\.xlsx?$")
PERSONAL = re.compile(r"(?i)user|student|staff|teacher|member|customer|patient|employee|pupil|murid|pelajar|guru|profile|librarian|prefect|attendance|order|invoice|export")
CHANGE = re.compile(r"(?i)/(?:\w*[-_/])?(?:edit|remove|delete|update|add|create|reset|save|change|set|upload|import|drop)\w*")
SHELL = re.compile(r"(?i)/(?:uploads?|files|media|images?|img|cache|tmp|temp|assets|static)/(?:[^?]*/)?[^/?]+\.(?:php\d?|phtml|phar|jspx?|aspx?|ashx|cgi|pl|py|sh)$|/(?:c99|r57|b374k|wso|alfa|shell|cmd|webshell|mini|up|x|1)\.(?:php|jsp|aspx?)$")
SECRET_ARG = re.compile(r"(?i)([?&;](?:\w*(?:pass|pwd|token|secret|key|session|auth|code|sig)\w*)=)[^&\s]+")
MAX_IPS = 200_000
STATIC = re.compile(r"(?i)\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|webp|map|mp4)$")


@dataclass
class Hit:
    ip: str
    t: float
    method: str
    path: str
    query: str
    status: int
    size: int
    ua: str
    where: str


def _time(s: str) -> float:
    for f in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%d %H:%M:%S"):
        try:
            d = datetime.strptime(s, f)
            return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
        except ValueError:
            pass
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        return 0.0


def _pick(d: dict, *names):
    for n in names:
        cur = d
        for part in n.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        if cur not in (None, ""):
            return cur[0] if isinstance(cur, list) and cur else cur
    return ""


def _split(url: str) -> tuple[str, str]:
    url = re.sub(r"^https?://[^/]+", "", str(url))
    a, _, b = url.partition("?")
    return a or "/", b


def _json(line: str, where: str) -> Hit | None:
    try:
        d = json.loads(line)
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None
    st = _pick(d, "status", "status_code", "statusCode", "proxy.statusCode", "response.status", "http.status_code", "EdgeResponseStatus")
    url = _pick(d, "request.uri", "uri", "url", "request_uri", "path", "proxy.path", "requestPath", "ClientRequestURI")
    if not str(st).isdigit() or not url:
        return None
    ts = _pick(d, "ts", "time", "timestamp", "timestampInMs", "@timestamp", "time_local", "date", "EdgeStartTimestamp")
    if isinstance(ts, (int, float)) or str(ts).replace(".", "", 1).isdigit():
        t = float(ts)
        t = t / 1000 if 1e11 < t < 1e14 else t / 1e9 if t >= 1e17 else t
    else:
        t = _time(str(ts))
    p, q = _split(url)
    size = str(_pick(d, "size", "bytes", "body_bytes_sent", "response.bytes", "EdgeResponseBytes") or 0)
    return Hit(str(_pick(d, "request.client_ip", "request.remote_ip", "remote_addr", "ip", "client_ip", "clientIp", "proxy.clientIp", "remote_ip", "ClientIP")), t, str(_pick(d, "request.method", "method", "proxy.method", "requestMethod", "ClientRequestMethod") or "GET").upper(),
               p, q, int(st), int(float(size)) if re.fullmatch(r"[\d.]+", size) else 0, str(_pick(d, "request.headers.User-Agent", "user_agent", "userAgent", "http_user_agent", "proxy.userAgent", "ClientRequestUserAgent")), where)


class Reader:
    def __init__(self):
        self.lines = self.known = 0
        self.ssh: list[tuple] = []
        self.kinds: Counter = Counter()

    def hits(self, files: list[Path]):
        for f in files:
            op = gzip.open if f.suffix == ".gz" else open
            cols: list[str] = []
            with op(f, "rt", encoding="utf-8", errors="replace") as fh:
                for no, line in enumerate(fh, 1):
                    line = line.rstrip("\n")
                    if not line.strip():
                        continue
                    where = f"{f.name}:{no}"
                    if line.startswith("#"):
                        if line.startswith("#Fields:"):
                            cols = line[8:].split()
                        continue
                    self.lines += 1
                    h = None
                    if cols:
                        v = dict(zip(cols, line.split()))
                        if v.get("sc-status", "").isdigit():
                            q = v.get("cs-uri-query", "-")
                            n = v.get("sc-bytes", "0")
                            h = Hit(v.get("c-ip", ""), _time(f"{v.get('date', '')} {v.get('time', '')}"), v.get("cs-method", "GET"), v.get("cs-uri-stem", "/"), "" if q == "-" else q, int(v["sc-status"]), int(n) if n.isdigit() else 0,
                                    v.get("cs(User-Agent)", "").replace("+", " "), where)
                            self.kinds["IIS"] += 1
                    elif line[0] == "{":
                        h = _json(line, where)
                        self.kinds["JSON"] += h is not None
                    elif m := COMBINED.match(line):
                        parts = m["req"].split(" ")
                        p, q = _split(parts[1]) if len(parts) > 1 else (m["req"][:80] or "/", "")
                        h = Hit(m["ip"], _time(m["t"]), parts[0] if len(parts) > 1 else "?", p, q, int(m["st"]), int(m["n"]) if m["n"].isdigit() else 0, m["ua"] or "", where)
                        self.kinds["Apache/Nginx"] += 1
                    elif m := SSH.search(line):
                        self.ssh.append((m["ip"], m["what"] == "Accepted", m["user"], where))
                        self.kinds["sign-in log"] += 1
                        self.known += 1
                        continue
                    if h:
                        self.known += 1
                        yield h


def show(h: Hit) -> str:
    """One request, without the secrets that sometimes stand in an address."""
    q = SECRET_ARG.sub(r"\1[hidden]", "?" + h.query)[:140] if h.query else ""
    return f"{h.method} {h.path[:120]}{q} answered {h.status} ({h.where})"


def when(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%d %b %Y %H:%M UTC") if t else "unknown time"


def analyse(files: list[str], asset: str = "log files") -> tuple[list[Finding], dict]:
    paths: list[Path] = []
    for f in files:
        p = Path(f)
        if p.is_dir():
            paths += sorted(x for x in p.rglob("*") if x.is_file() and re.search(r"(?i)\.log|access|auth|\.gz$|\.jsonl?$", x.name))
        elif p.is_file():
            paths.append(p)
        else:
            raise ValueError(f"log file not found: {f}")
    rd = Reader()
    out: list[Finding] = []

    def add(rule, title, sev, ev, impact, fix, ver=V.NEEDS_MANUAL.value, conf="medium"):
        out.append(Finding(title=title, category="breach-signs", severity=sev, asset=asset, source="aegis-log", rule_id=f"log:{rule}", evidence=ev[:900], confidence=conf, verification=ver, impact=impact, remediation=fix, cwe=["CWE-778"] if rule == "gap" else []))

    first = last = 0.0
    total, ips = 0, Counter()
    sizes: dict[int, Counter] = defaultdict(Counter)                     # how big an ordinary "not found" page or a single-page site's answer is
    tries, worked = Counter(), []
    attacked: dict[str, list[Hit]] = defaultdict(list)
    secrets, shells, tools, changers = [], [], Counter(), []
    logins: dict[str, list[tuple[float, int, int, Hit]]] = defaultdict(list)
    records: dict[tuple[str, str], set] = defaultdict(set)
    data_bytes, data_n, personal = Counter(), Counter(), defaultdict(set)
    hours: Counter = Counter()
    page_size: dict[str, Counter] = defaultdict(Counter)
    for h in rd.hits(paths):
        total += 1
        ips[h.ip] += len(ips) < MAX_IPS
        if h.t:
            first, last = min(first or h.t, h.t), max(last, h.t)
            hours[int(h.t // 3600)] += 1
        ok = 200 <= h.status < 300
        if ok:
            sizes[h.status][h.size] += 1
            if len(page_size) < 20_000:
                page_size[h.path][h.size] += 1
        raw = unquote_plus(unquote_plus(h.path + ("?" + h.query if h.query else "")))
        for kind, label, rx in ATTACKS:
            if rx.search(raw):
                tries[label] += 1
                if ok and len(attacked[kind]) < 5000:
                    attacked[kind].append(h)
                break
        if TOOL.search(h.ua):
            tools[(h.ip, TOOL.search(h.ua).group(0).lower())] += 1
        if ok and SECRET.search(h.path) and h.size > 0:
            secrets.append(h)
        if ok and SHELL.search(h.path) and (h.method == "POST" or h.query or not re.search(r"(?i)\.(?:py|sh|pl|cgi)$", h.path)):       # a script that is only offered for download is no back door
            shells.append(h)
        if h.method == "POST" and LOGIN.search(h.path):
            logins[h.ip].append((h.t, h.status, h.size, h))
        if h.status < 400 and SCRIPTED.search(h.ua) and h.method in ("GET", "POST", "PUT", "PATCH", "DELETE") and CHANGE.search(h.path) and not LOGIN.search(h.path) and not STATIC.search(h.path) and len(changers) < 5000:
            changers.append(h)
        if ok and h.method == "GET" and not STATIC.search(h.path):
            m = re.search(r"/(\d{1,12})(?=/|$)|[?&](\w*id)=(\d{1,12})", h.path + ("?" + h.query if h.query else ""))
            if m and len(records) < 200_000:
                num = m.group(1) or m.group(3)
                records[(h.ip, h.path.replace("/" + num, "/{number}") + ("?" + m.group(2) if m.group(2) else ""))].add(int(num))
            if DATA.search(h.path):
                data_bytes[h.ip] += h.size
                data_n[h.ip] += 1
                if PERSONAL.search(h.path):
                    personal[h.ip].add(h.path)

    usual = {n for n, c in sizes[200].items() if c > max(20, total * 0.05)}     # many single-page sites answer every address with the same page: that is no leak
    secrets = [h for h in secrets if h.size not in usual]
    if secrets:
        by = Counter(h.path for h in secrets)
        add("secret-file", f"Secret files were handed out: {', '.join(p for p, _ in by.most_common(3))[:120]}", "critical", f"{len(secrets)} times, last {when(max(h.t for h in secrets))}. " + "; ".join(show(h) for h in secrets[:4]),
            "Passwords, keys or a copy of the database may be in strangers' hands.", "Remove the file from the site today. Then change every password and key that stood in it, also the database password, and look who used them.", V.LIKELY.value, "high")
    if shells:
        by = Counter(h.path for h in shells)
        add("back-door", f"A program file in an upload folder was used: {by.most_common(1)[0][0][:100]}", "critical", f"{len(shells)} calls from {len({h.ip for h in shells})} addresses, first {when(min(h.t for h in shells if h.t) if any(h.t for h in shells) else 0)}. " + "; ".join(show(h) for h in shells[:4]),
            "This is what a planted back door looks like: somebody may control the server.", "Take the site offline, keep a copy of the file and the logs, then run `aegis file-check` on the web folder. Restore from a clean backup and change all passwords.", V.LIKELY.value)
    for kind, label, _ in ATTACKS:
        hs = [h for h in attacked[kind] if h.size not in usual]
        odd = [h for h in hs if h.size and page_size.get(h.path) and page_size[h.path][h.size] <= max(3, len(hs) // 3) and page_size[h.path].most_common(1)[0][0] != h.size]
        if kind in ("sql", "traversal", "command") and odd:
            add(f"attack-answered:{kind}", f"Attack attempts ({label}) got an unusual, normal-looking answer", "high", f"{len(odd)} of {tries[label]} attempts. The answer had another size than usual for that page: " + "; ".join(show(h) for h in odd[:4]),
                "One of these attempts may have worked.", "Repeat the first one on a copy of the site and see what comes back. Repair the page, then look for new accounts and changed files since that time.", V.NEEDS_MANUAL.value)
    if sum(tries.values()):
        who = Counter(h.ip for v in attacked.values() for h in v)
        add("attacks", f"{sum(tries.values())} attack attempts in the log", "low", ", ".join(f"{k}: {v}" for k, v in tries.most_common()) + (f". Most answered ones from {', '.join(i for i, _ in who.most_common(3))}" if who else "") + ". Every site on the internet sees these; an attempt is not a break-in.",
            "Shows what attackers look for on this site.", "Slow down or block the busiest addresses, and make sure `aegis scan` finds nothing of that kind.", V.INFORMATIONAL.value, "high")
    if tools:
        own = sum(n for (_, k), n in tools.items())
        add("scanners", "Attack tools were run against the site", "medium", f"{own} requests: " + ", ".join(f"{k} from {ip} ({n})" for (ip, k), n in tools.most_common(6)) + ". Your own tests appear here too.", "Somebody mapped the weak points of the site.", "Compare the times with your own tests. Block unknown sources and check the findings above first.", V.LIKELY.value)

    # ---- passwords
    guess, broke = [], []
    for ip, xs in logins.items():
        xs.sort(key=lambda x: x[0])
        bad = [x for x in xs if x[1] in (400, 401, 403, 422, 429)]
        same: Counter = Counter()
        if not bad and len(xs) >= 20:                                     # many sites answer a wrong password with 200 and the same page
            same = Counter((x[1], x[2]) for x in xs)
            top = same.most_common(1)[0]
            if top[1] >= len(xs) * 0.8:
                bad = [x for x in xs if (x[1], x[2]) == top[0]]
        if len(bad) >= 10:
            guess.append((ip, len(bad)))
            run = 0
            for x in xs:
                if x in bad:
                    run += 1
                elif x[1] < 400:
                    if run >= 10:
                        broke.append((ip, run, x[3]))
                    run = 0
    if broke:
        add("guessed-login", "A login worked right after many wrong ones", "critical", "; ".join(f"{ip}: {n} wrong tries, then {show(h)} on {when(h.t)}" for ip, n, h in broke[:5]), "A password was probably guessed and somebody is using the account.",
            "Find the account that signed in at that time, sign it out everywhere, set a new password, and check what it did afterwards. Then block an address after 5 to 10 wrong tries.", V.LIKELY.value)
    if guess:
        guess.sort(key=lambda g: -g[1])
        add("guessing", "Somebody was guessing passwords", "medium" if not broke else "high", f"{len(guess)} addresses with 10 or more wrong logins: " + ", ".join(f"{ip} ({n})" for ip, n in guess[:6]), "Weak passwords are found this way.",
            "Slow down or block after 5 to 10 wrong tries, and check passwords with `aegis password-check`.", V.LIKELY.value)
    fails = sum(1 for xs in logins.values() for x in xs if x[1] in (401, 403))
    if not guess and fails >= 200 and len(logins) >= 50:
        add("guessing-spread", "Many wrong logins from many addresses", "medium", f"{fails} refused logins from {len(logins)} addresses, few from each.", "Attackers spread their tries so that no single address stands out.", "Limit wrong tries per account as well as per address, and ask for a second step for administrators.")
    sb, sg = Counter(ip for ip, ok, _, _ in rd.ssh if not ok), {ip: (u, w) for ip, ok, u, w in rd.ssh if ok}
    inside = [(ip, sb[ip], *sg[ip]) for ip in sg if sb[ip] >= 10]
    if inside:
        add("guessed-ssh", "A server login (SSH) worked after many wrong ones", "critical", "; ".join(f"{ip}: {n} wrong tries, then in as {u} ({w})" for ip, n, u, w in inside[:5]), "Somebody may have full control of the server.",
            "Disconnect that session, change the password, allow keys only (PasswordAuthentication no), and run `aegis host` on the server.", V.LIKELY.value)
    elif sum(sb.values()) >= 50:
        add("guessing-ssh", "Password guessing against the server login (SSH)", "medium", f"{sum(sb.values())} wrong logins from {len(sb)} addresses. None of the addresses with 10 or more wrong tries got in.", "A weak server password would be found.", "Allow keys only, or let only your own addresses reach port 22.", V.LIKELY.value)

    # ---- copying
    walks = sorted(((k, v) for k, v in records.items() if len(v) >= 50), key=lambda x: -len(x[1]))
    walks = [(k, v) for k, v in walks if (max(v) - min(v) + 1) <= len(v) * 3]
    if walks:
        add("record-walk", "Somebody opened record after record by counting up the number", "high", "; ".join(f"{ip} opened {len(v)} different numbers at {p}" for (ip, p), v in walks[:5]), "Typical for copying a whole list of people or orders.",
            "Check that each record is given only to its owner, limit how many can be opened per minute, and find out what this address saw.", V.LIKELY.value)
    if len(data_bytes) >= 5:
        vals = sorted(data_bytes.values())
        mid = vals[len(vals) // 2]
        big = [(ip, n) for ip, n in data_bytes.most_common(5) if n > max(20_000_000, mid * 50)]
        if big:
            add("much-data", "Some addresses fetched far more data than the others", "medium", "; ".join(f"{ip}: {n / 1e6:.0f} MB in {data_n[ip]} calls" for ip, n in big) + f". The usual visitor fetches {mid / 1e6:.2f} MB from the data addresses.", "May be a copy of your data, or a backup job of your own.",
                "Find out who this is. If it is unknown, treat the data as copied.")
    strangers = {ip: v for ip, v in personal.items() if len(v) >= 3 and not logins.get(ip) and ips[ip] <= data_n[ip] * 1.5}
    if strangers:
        add("lists-fetched", "Lists of people were fetched directly, without opening the site", "high", "; ".join(f"{ip}: {', '.join(sorted(v)[:4])}" for ip, v in list(strangers.items())[:4]), "A person opens pages first. Only a script goes straight to the lists, and they were given out.",
            "Ask for a login at these addresses (`aegis code-check` lists the open ones). If the address is unknown to you, the people in the lists may have to be informed.")
    if changers:
        by = Counter((h.method, h.path) for h in changers)
        add("scripted-change", "A script, not a browser, called addresses that change data", "high", f"{len(changers)} accepted calls from {', '.join(i for i, _ in Counter(h.ip for h in changers).most_common(3))}: " + "; ".join(f"{m} {p} ({n})" for (m, p), n in by.most_common(5)),
            "Somebody may have changed accounts, roles or records without using the site.", "Compare the records with a backup from before " + when(min((h.t for h in changers if h.t), default=0)) + ". Ask for a login and the right role at these addresses.")

    # ---- holes in the log
    if last - first > 3 * 86400 and total > 2000:
        ks = sorted(hours)
        per = total / max(1, (last - first) / 3600)
        gaps = [(a, b) for a, b in zip(ks, ks[1:]) if b - a >= max(6, 60 / per)]
        if gaps:
            a, b = max(gaps, key=lambda g: g[1] - g[0])
            add("gap", "The log has a hole", "medium", f"Nothing between {when(a * 3600 + 3600)} and {when(b * 3600)}, although about {per:.0f} requests an hour are normal.", "Either the site was down, or somebody removed traces.", "Compare with the hosting company's records. Send logs to a second place where the web server cannot delete them.")
    info = {"files": [p.name for p in paths], "lines": rd.lines, "understood": rd.known, "requests": total, "visitors": len(ips), "from": when(first), "to": when(last), "kinds": dict(rd.kinds)}
    return out, info


def summary(info: dict) -> str:
    s = f"{info['understood']:,} of {info['lines']:,} lines understood ({', '.join(f'{k}: {v:,}' for k, v in info['kinds'].items()) or 'no known format'}), {info['requests']:,} requests from {info['visitors']:,} addresses, {info['from']} to {info['to']}"
    if not info["understood"]:
        return "NOT ASSESSED: no line of this file has a format AEGIS knows. " + s
    return s + ("" if info["understood"] >= info["lines"] * 0.8 else ". WARNING: many lines were not understood, so signs may be missing")
