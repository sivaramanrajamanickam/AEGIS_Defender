"""AEGIS original web audit module.

Covers the weaknesses that show up on most client sites so they can be triaged in
seconds: security headers, cookies, CORS, TLS, exposed files, JS secrets / source
maps / outdated libraries, mixed content, directory listing, HTTP methods and
disclosure. Every outbound request goes through ScopeGuard.

Findings are 'confirmed' only when AEGIS directly observed the condition
(e.g. a header is absent, a file's content matches a signature).
"""
from __future__ import annotations

import asyncio
import tempfile
import os
import hashlib
import re
import secrets
import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import quote, urljoin, urlparse

import httpx

from ..models import Finding, Verification as V
from ..scope import ScopeGuard, ScopeError
from . import careful
from .apiexpo import public_by_design

UA = "AEGIS-Assessment/0.1 (authorised security assessment)"
CONF, LIKELY, MANUAL, INFO = V.CONFIRMED.value, V.LIKELY.value, V.NEEDS_MANUAL.value, V.INFORMATIONAL.value


def safe_preview(body: str, lines: int = 3) -> str:
    """Show the shape of an exposed file (keys, section names) but never its secret values."""
    out = []
    for ln in body.splitlines()[:lines]:
        out.append(re.sub(r"(=|:\s*)\S+", r"\1***", ln)[:60])
    return " | ".join(out)


def redact(s: str, keep: int = 4) -> str:
    return s if len(s) <= keep * 2 else s[:keep] + "…" + s[-2:] + f" (len {len(s)}, redacted)"


# ---------------------------------------------------------------- knowledge ---
SECRET_PATTERNS = {
    "AWS access key id": (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "critical"),
    "Google API key": (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "medium"),
    "Stripe live secret key": (re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b"), "critical"),
    "Slack token": (re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b"), "high"),
    "GitHub token": (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "critical"),
    "Private key block": (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "critical"),
    "Hard-coded credential assignment": (re.compile(
        r"""(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*["']([^"'\s]{8,})["']"""), "medium"),
    "JSON Web Token": (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "medium"),
}

# (regex on script URL or content, name, fixed-in, severity, cves/notes)
OUTDATED_LIBS = [
    (re.compile(r"jquery[-.]?(\d+)\.(\d+)\.(\d+)", re.I), "jQuery", (3, 5, 0), "medium", ["CVE-2020-11022", "CVE-2020-11023"]),
    (re.compile(r"bootstrap[-.@/]?v?(\d+)\.(\d+)\.(\d+)", re.I), "Bootstrap", None, "low", ["CVE-2019-8331", "CVE-2024-6531"]),
    (re.compile(r"angular(?:\.min)?\.js.*?(1\.\d+\.\d+)|angularjs/(1\.\d+\.\d+)", re.I), "AngularJS 1.x (end-of-life)", None, "medium", []),
    (re.compile(r"lodash[-.@/]?v?(\d+)\.(\d+)\.(\d+)", re.I), "lodash", (4, 17, 21), "high", ["CVE-2021-23337", "CVE-2020-8203"]),
    (re.compile(r"moment[-.@/]?v?(\d+)\.(\d+)\.(\d+)", re.I), "Moment.js", (2, 29, 4), "medium", ["CVE-2022-31129"]),
]

# path, signature regex (must match body), title, severity, impact
EXPOSED = [
    ("/.git/config", r"\[core\]|\[remote ", "Exposed Git repository", "high", "Full source code and history can be downloaded, often including credentials."),
    ("/.git/HEAD", r"^ref: refs/", "Exposed Git repository (HEAD)", "high", "Full source code and history can be downloaded."),
    ("/.svn/entries", r"^\d+\s*\n|dir\n", "Exposed Subversion metadata", "high", "Source code disclosure."),
    ("/.env", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "Exposed .env file", "critical", "Typically holds DB passwords, API keys and app secrets."),
    ("/service-account.json", r"\"private_key\"\s*:", "Google service-account key exposed", "critical", "Whoever has the file can act as the server in Google Cloud and Firebase."),
    ("/.DS_Store", r"Bud1", "Exposed .DS_Store file", "low", "Leaks directory/file names."),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", "phpinfo() page exposed", "medium", "Discloses configuration, paths and environment."),
    ("/info.php", r"phpinfo\(\)|PHP Version", "phpinfo() page exposed", "medium", "Discloses configuration, paths and environment."),
    ("/server-status", r"Apache Server Status", "Apache server-status exposed", "medium", "Leaks live requests, client IPs and URLs."),
    ("/server-info", r"Apache Server Information", "Apache server-info exposed", "medium", "Leaks module/config details."),
    ("/wp-config.php.bak", r"DB_PASSWORD|DB_NAME", "WordPress config backup exposed", "critical", "Database credentials disclosed."),
    ("/wp-config.php~", r"DB_PASSWORD|DB_NAME", "WordPress config backup exposed", "critical", "Database credentials disclosed."),
    ("/config.php.bak", r"(?i)password|db_", "Config backup exposed", "high", "Credentials may be disclosed."),
    ("/actuator/env", r"propertySources|activeProfiles", "Spring Boot Actuator /env exposed", "high", "Environment/config incl. secrets may be disclosed."),
    ("/actuator/heapdump", r"JAVA PROFILE|HPROF", "Spring Boot heapdump exposed", "critical", "Memory dump can contain credentials and sessions."),
    ("/actuator", r"\"_links\"", "Spring Boot Actuator index exposed", "medium", "Management endpoints reachable."),
    ("/debug/default/view", r"Yii Debugger|yii", "Yii debug panel exposed", "high", "Debug info disclosure."),
    ("/_profiler", r"Symfony Profiler", "Symfony profiler exposed", "high", "Debug info disclosure."),
    ("/telescope", r"Laravel Telescope", "Laravel Telescope exposed", "high", "Request/DB/log data exposed."),
    ("/phpmyadmin/", r"phpMyAdmin", "phpMyAdmin reachable from the internet", "medium", "DB admin login exposed to brute force/exploits."),
    ("/adminer.php", r"Adminer", "Adminer reachable from the internet", "high", "DB admin tool exposed."),
    ("/swagger.json", r"\"swagger\"|\"openapi\"", "API schema (Swagger) publicly accessible", "low", "Full API surface disclosed; review for undocumented/admin endpoints."),
    ("/docs", r"(?i)swagger-ui|redoc|openapi", "API documentation page publicly accessible", "low", "Full API surface disclosed."),
    ("/openapi.json", r"\"openapi\"", "API schema (OpenAPI) publicly accessible", "low", "Full API surface disclosed."),
    ("/swagger-ui.html", r"swagger-ui|Swagger UI", "Swagger UI publicly accessible", "low", "Interactive API console exposed."),
    ("/api-docs", r"(?i)\"swagger\"|\"openapi\"|swagger-ui|redoc", "API docs publicly accessible", "low", "API surface disclosed."),
    ("/xmlrpc.php", r"XML-RPC server accepts POST", "WordPress XML-RPC enabled", "low", "Brute-force amplification / pingback abuse."),
    ("/readme.html", r"WordPress", "WordPress readme exposes version", "info", "Version fingerprinting."),
    ("/.htpasswd", r"^[^:\s]+:\$?[\w./$]+", "Exposed .htpasswd", "high", "Password hashes disclosed."),
    ("/backup.sql", r"(?i)CREATE TABLE|INSERT INTO", "Database dump exposed", "critical", "Full database contents downloadable."),
    ("/dump.sql", r"(?i)CREATE TABLE|INSERT INTO", "Database dump exposed", "critical", "Full database contents downloadable."),
    ("/composer.lock", r"\"packages\"", "composer.lock exposed", "low", "Dependency inventory disclosed."),
    ("/package.json", r"\"(dependencies|devDependencies|scripts)\"", "package.json exposed", "low", "Dependency inventory disclosed."),
    ("/web.config", r"<configuration", "web.config exposed", "high", "Server configuration disclosed."),
    ("/.well-known/security.txt", None, "security.txt", "info", ""),
]

SEC_HEADERS = {
    "strict-transport-security": ("Missing HSTS header", "medium", "CWE-319",
        "Browsers can be downgraded to HTTP (SSL stripping).", "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' once all subdomains support HTTPS."),
    "content-security-policy": ("Missing Content-Security-Policy", "medium", "CWE-693",
        "No browser-enforced mitigation for XSS/data injection.", "Define a restrictive CSP (start with Report-Only), avoid 'unsafe-inline'."),
    "x-content-type-options": ("Missing X-Content-Type-Options", "low", "CWE-693",
        "MIME sniffing may turn uploads into executable content.", "Add 'X-Content-Type-Options: nosniff'."),
    "referrer-policy": ("Missing Referrer-Policy", "low", "CWE-200",
        "Full URLs (possibly with tokens) can leak to third parties.", "Add 'Referrer-Policy: strict-origin-when-cross-origin' or stricter."),
    "permissions-policy": ("Missing Permissions-Policy", "low", "CWE-693",
        "Browser features (camera, geolocation...) not restricted for embedded content.", "Add a Permissions-Policy denying unused features."),
}


@dataclass
class CheckRecord:
    id: str
    category: str
    status: str = "pending"     # executed | skipped | error
    detail: str = ""


def _read_cert(der: bytes | None) -> dict:
    """Dates of a certificate that did not pass validation (Python only decodes trusted ones by itself)."""
    if not der:
        return {}
    fd, name = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(name)
    except (AttributeError, ssl.SSLError, OSError, ValueError):
        return {}
    finally:
        os.unlink(name)


class WebAuditor:
    def __init__(self, guard: ScopeGuard, base_url: str, profile: str = "passive", crawl: dict | None = None, auth_cfg=None):
        self.g, self.base, self.profile = guard, base_url.rstrip("/"), profile
        self.crawl_opts = {"enabled": True, "max_pages": 150, "max_depth": 4, "max_seconds": 420, **(crawl or {})}
        self.auth_cfg = auth_cfg                  # in-memory only: never stored, never printed
        self.details: dict[str, str] = {}
        self.crawl_res = None
        self._relogins: dict = {}                 # label -> how often its session had to be renewed
        self._auth: dict = {}                     # label -> (Session, CrawlResult)
        self.host = urlparse(base_url).hostname or ""
        self.findings: list[Finding] = []
        self.assets: list[dict] = []
        self.checks: list[CheckRecord] = []
        self.client: httpx.AsyncClient | None = None
        self.home: httpx.Response | None = None
        self.home_text = ""
        self._soft404 = None
        self.js_texts: list[str] = []
        self.gate = careful.Gate(bool(auth_cfg and auth_cfg.write_approved))

    # ----- plumbing ---------------------------------------------------------
    @staticmethod
    def _rand() -> str:
        return secrets.token_hex(4)

    def add(self, **kw):
        kw.setdefault("asset", self.host)
        kw.setdefault("source", "aegis-web")
        self.findings.append(Finding(**kw))

    async def get(self, url: str, method="GET", max_redirects=5, **kw) -> httpx.Response | None:
        """Scope-checked request that validates every redirect hop."""
        client = kw.pop("client", None) or self.client
        r = None
        for _ in range(max_redirects + 1):
            self.g.check_url(url)
            await self.g.throttle()
            try:
                r = await client.request(method, url, follow_redirects=False, **kw)
            except (httpx.HTTPError, httpx.InvalidURL):          # a page can contain addresses that are not valid at all
                return r              # nothing answered: None. A redirect that leads to a dead address: the redirect itself, the site is alive
            if r.is_redirect and r.headers.get("location"):
                nxt = urljoin(url, r.headers["location"])
                try:
                    self.g.check_url(nxt, "redirect")
                except ScopeError:
                    return r          # do not follow out of scope; return the redirect itself
                url = nxt
                if method == "POST" and r.status_code in (301, 302, 303):     # like a browser: the answer page after a form is fetched with GET, not posted again
                    method = "GET"
                    for k in ("data", "json", "content", "files"):
                        kw.pop(k, None)
                continue
            return r
        return r

    async def _run_check(self, cid, cat, min_profile, fn):
        rec = CheckRecord(cid, cat)
        self.checks.append(rec)
        order = {"passive": 0, "active_safe": 1, "advanced": 2}
        if order[self.profile] < order[min_profile]:
            rec.status, rec.detail = "skipped", f"needs profile {min_profile}"
            return
        try:
            await fn()
            rec.status = "executed"
            rec.detail = self.details.pop(cid, "")
        except ScopeError as e:
            rec.status, rec.detail = "error", f"scope: {e}"
        except Exception as e:
            rec.status, rec.detail = "error", f"{type(e).__name__}: {e}"

    # ----- entry ------------------------------------------------------------
    async def run(self):
        careful.GATE.set(self.gate)
        async with httpx.AsyncClient(headers={"User-Agent": UA}, timeout=15, verify=False, event_hooks=self.gate.hooks()) as c:  # nosec B501 - auditing sites with broken certs is the point; cert validity is reported by check_tls
            self.client = c
            try:
                self.home = await self.get(self.base + "/")
            except ScopeError as e:
                self.checks.append(CheckRecord("scope", "recon", "error", f"refused: {e}"))
                return self
            if self.home is None and self.profile == "advanced":             # no HTTP/1.1 answer at all: perhaps a gRPC service
                from . import services
                self.findings += (fs := await services.grpc_only(self))
                if fs:
                    self.checks.append(CheckRecord("grpc", "api", "executed", "the target speaks only HTTP/2 (gRPC): the web page tests do not apply"))
                    return self
            if self.home is None:
                self.checks.append(CheckRecord("reachability", "recon", "error", "target unreachable"))
                self.add(title="NOT ASSESSED: the address did not answer", category="coverage", severity="info", url=self.base + "/", rule_id="coverage:unreachable", confidence="high", verification=INFO,
                         evidence="No connection could be made, so not one check ran. An empty list below says nothing about the safety of this site.",
                         remediation="Check the address, the port and whether the site is running, then scan again.")
                return self
            self.home_text = self.home.text[:600_000] if "html" in self.home.headers.get("content-type", "") or True else ""
            self.assets.append({"type": "http_service", "value": self.base, "status": self.home.status_code,
                                "server": self.home.headers.get("server", ""), "tech": self._tech()})
            disposable = bool(self.auth_cfg and self.auth_cfg.write_approved and (self.auth_cfg.manifest or {}).get("disposable") is True)
            steps = ([("cache-first-answer", "access-control", "advanced", self.check_first_answer)] if disposable and self.crawl_opts.get("seeds") else []) + [      # must come before anything else asks for these pages
                ("headers", "security-headers", "passive", self.check_headers),
                ("disclosure", "info-disclosure", "passive", self.check_disclosure),
                ("cookies", "cookies", "passive", self.check_cookies),
                ("https-redirect", "tls", "passive", self.check_https_redirect),
                ("tls-cert", "tls", "passive", self.check_tls),
                ("html", "frontend", "passive", self.check_html),
                ("js", "frontend", "passive", self.check_js),
                ("dns-email", "dns-email", "passive", self.check_dns),
                ("crawl", "crawl", "active_safe", self.check_crawl),
                ("cors", "cors", "active_safe", self.check_cors),
                ("product-version", "tech-fingerprint", "active_safe", self.check_product),
                ("exposed-files", "exposed-files", "active_safe", self.check_exposed),
                ("http-methods", "http-methods", "active_safe", self.check_methods),
                ("directory-listing", "exposed-files", "active_safe", self.check_dirlist),
                ("graphql", "api", "active_safe", self.check_graphql),
                ("malware-page", "malware", "passive", self.check_malware_page),
                ("api-exposure", "api", "active_safe", self.check_api_exposure),
                ("cloud-buckets", "cloud", "active_safe", self.check_cloud_buckets),
                ("dangling-dns", "cloud", "passive", self.check_dangling_dns),
                ("ratelimit-burst", "rate-limiting", "advanced", self.check_ratelimit_burst),
                ("ratelimit-login", "rate-limiting", "advanced", self.check_ratelimit_login),
            ]
            if self.auth_cfg and self.auth_cfg.accounts:
                steps.append(("authenticated", "authenticated", "active_safe", self.check_auth))
            else:
                self.checks.append(CheckRecord("authenticated", "authenticated", "skipped", "no test account supplied: only what a visitor can reach was assessed"))
            steps.append(("credentials", "credentials", "active_safe", self.check_credentials))
            steps.append(("multi-step", "access-control", "advanced", self.check_flows))       # before the probes: they also test the pages found here
            steps.append(("param-probes", "injection", "advanced", self.check_probes))
            steps.append(("stateful", "injection", "advanced", self.check_stateful))
            steps.append(("every-mode", "injection", "advanced", self.check_deep))
            steps.append(("known-products", "cve-detection", "advanced", self.check_products))
            steps.append(("library-flaws", "cve-detection", "advanced", self.check_knownflaws))
            steps.append(("proxy-cache", "access-control", "advanced", self.check_edge))
            if self.crawl_opts.get("enabled"):
                steps.append(("web-services", "api", "advanced", self.check_services))
                steps.append(("shared-cache", "access-control", "advanced", self.check_cache))
            if self.crawl_opts.get("visitor"):
                steps.append(("visitor-view", "visitor-safety", "active_safe", self.check_visitor))
            else:
                self.checks.append(CheckRecord("visitor-view", "visitor-safety", "skipped", "not asked for (--visitor-view): outside scripts and browser behaviour were NOT assessed"))
            if self.crawl_opts.get("js"):
                steps.append(("runtime-xss", "injection", "advanced", self.check_domxss))
            try:
                for cid, cat, prof, fn in steps:
                    if self._auth and cid in ("multi-step", "param-probes", "stateful", "every-mode", "library-flaws", "proxy-cache", "shared-cache", "runtime-xss"):
                        await self.keep_signed_in()
                    await self._run_check(cid, cat, prof, fn)
                await self._finish_auth()
            finally:
                for sess, _ in self._auth.values():
                    if sess.client:
                        await sess.client.aclose()
            if self._relogins:
                self.checks.append(CheckRecord("session-renewed", "authenticated", "executed", "sessions that ended during testing and were renewed: " + ", ".join(f"{k} {v}x" for k, v in self._relogins.items())))
            if self.gate.refused:
                names = sorted(self.gate.refused)
                self.checks.append(CheckRecord("data-changing-addresses", "api", "skipped", f"{len(names)} addresses that change data by their name were NOT called: {', '.join(names[:12])}{' ...' if len(names) > 12 else ''}. "
                                               "Check in the source code that each one asks for a login."))
            self.assets.append({"type": "request_log", "value": f"{sum(self.gate.log.values())} requests to {len(self.gate.log)} different addresses and answers", "rows": self.gate.rows()})
            self._scrub()
            seen_ids, uniq = set(), []
            for f in self.findings:                     # same rule + asset + URL seen by several sessions = one finding
                if f.id not in seen_ids:
                    seen_ids.add(f.id)
                    uniq.append(f)
            self.findings = uniq
        return self

    def _scrub(self):
        """Last line of defence: no credential or session token may appear in anything that is stored."""
        if not self.auth_cfg:
            return
        sec = self.auth_cfg.secrets() + [s.token for s, _ in self._auth.values() if s.token] + [x for s, _ in self._auth.values() for x in s.extra_secrets]
        from .auth import scrub
        for f in self.findings:
            for k in ("title", "evidence", "description", "url", "impact", "remediation"):
                setattr(f, k, scrub(getattr(f, k) or "", sec))
        for c in self.checks:
            c.detail = scrub(c.detail, sec)
        for a in self.assets:
            for k, v in list(a.items()):
                if isinstance(v, str):
                    a[k] = scrub(v, sec)

    # ----- crawl / authenticated / probes -----------------------------------
    async def check_crawl(self):
        from . import crawler
        o = self.crawl_opts
        if not o["enabled"]:
            self.details["crawl"] = "disabled by the operator: only the home page, its scripts and the known-path lists were assessed"
            return
        if o.get("repo"):                                          # the owner handed over the source code: every address in it is tested, also those nothing links to
            from .. import sourcemap
            try:
                rs = sourcemap.routes(o["repo"])
                o["seeds"] = list(o.get("seeds") or []) + rs
                self.assets.append({"type": "source_routes", "value": sourcemap.describe(rs), "routes": [f"{r['method']} {r['path']}" for r in rs]})
            except (ValueError, OSError) as e:
                self.assets.append({"type": "source_routes", "value": f"source code NOT used: {e}"})
        res = await crawler.crawl(self, self.client, [self.base + "/"], "anonymous", o["max_pages"], o["max_depth"], o["max_seconds"])
        self.crawl_res = res
        if self.crawl_opts.get("seeds"):
            res.__dict__.setdefault("seed_count", crawler.apply_seeds(res, self.base, self.crawl_opts["seeds"]))
            await crawler.fetch_seed_pages(self, self.client, res, self.crawl_opts["seeds"])
        js_note = await self._js_pass(res, "anonymous", None)
        self.findings += crawler.analyse(self, res)
        self.findings += await crawler.scan_scripts(self, self.client, res)
        src = next((a["value"] for a in self.assets if a["type"] == "source_routes"), "")
        self.details["crawl"] = res.summary() + (f" | {src}" if src else "") + js_note
        self._crawl_assets(res, "anonymous")

    async def _js_pass(self, res, label, session) -> str:
        """Optional browser pass over an existing crawl. Never silent: returns a sentence for the report either way."""
        if not self.crawl_opts.get("js"):
            return ""
        from . import jscrawl
        ok, why = jscrawl.available()
        if not ok:
            return f" | JavaScript crawl NOT performed: {why}"
        cookies = {c.name: c.value for c in session.client.cookies.jar} if session and session.client else None
        hdr = {k: v for k, v in session.client.headers.items() if k.lower() == "authorization"} if session and session.client else None
        storage = dict(session.storage) if session and session.storage else {}
        tok = (session.token or getattr(session.account, "bearer", "")) if session else ""
        if tok:                                                  # single-page apps keep the login token in browser storage: give the browser the same session
            keys = ("token", "access_token", "accessToken", "jwt", "authToken", "auth_token", "id_token")
            for kind in ("local", "session"):
                storage[kind] = {**{k: tok for k in keys}, **storage.get(kind, {})}
            cookies = {**(cookies or {}), "token": tok}
        try:
            st = await jscrawl.render_crawl(self, res, cookies, hdr, label, self.crawl_opts.get("js_pages", 40), storage=storage or None)
        except Exception as e:
            return f" | JavaScript crawl NOT performed: {type(e).__name__}: {str(e)[:160]}"
        return (f" | browser pass: {st['rendered']} pages rendered, {st['new_pages']} extra pages found, {len(st['api_calls'])} background API calls seen; "
                f"blocked {st['blocked_writes']} write requests, {st['blocked_out_of_scope']} out-of-scope, {st['blocked_unsafe']} logout/delete-style navigations"
                + ("; the site showed the browser its sign-in page, so the signed-in part was NOT explored with the browser" if st.get("signed_out") else ""))

    def _crawl_assets(self, res, label):
        self.assets.append({"type": "crawl_summary", "value": label, "pages": len(res.pages), "forms": len(res.forms), "limit": res.limit_hit,
                            "skipped": dict(res.skipped), "out_of_scope_hosts": sorted(res.external)[:30], "detail": res.summary()})
        for u, i in list(res.pages.items())[:400]:
            self.assets.append({"type": "page", "value": u, "status": i["status"], "title": i.get("title", ""), "as": label})
        for u, names in list(res.params.items())[:200]:                      # addresses that take a parameter, search boxes included
            if names and "?" not in u:
                self.assets.append({"type": "endpoint", "value": u + "?" + "&".join(f"{quote(str(n))}=1" for n in sorted(names)[:12]), "source": "crawl parameters"})

    async def check_auth(self):
        from . import crawler, auth
        cfg, o = self.auth_cfg, self.crawl_opts
        anon = self.crawl_res or crawler.CrawlResult()
        seen_labels = set()
        for n, acct in enumerate(cfg.accounts):
            if acct.label in seen_labels:
                acct.label = f"{acct.label}-{n + 1}"
            seen_labels.add(acct.label)
            s = await auth.login(self, cfg, acct, anon.forms)
            self.assets.append({"type": "auth_session", "value": acct.label, "ok": s.ok, "detail": s.detail})
            if not s.ok:
                self.add(title=f"Authenticated testing NOT performed for account '{acct.label}'", category="coverage", severity="info", url=s.login_page or self.base + "/",
                         evidence=s.detail, confidence="high", verification=INFO, rule_id=f"auth:not-performed:{acct.label}",
                         description="No result below should be read as 'the logged-in part of the site is fine' - it was not assessed.",
                         remediation="Check the username/password, give the login page address, or supply a session cookie, then re-run.")
                if s.client:
                    await s.client.aclose()
                continue
            self.findings += auth.cookie_findings(self, s)
            res = await crawler.crawl(self, s.client, [s.landing, self.base + "/"], f"logged in as {acct.label}", o["max_pages"], o["max_depth"], o["max_seconds"], extra_seed_sources=False)
            if o.get("seeds"):
                crawler.apply_seeds(res, self.base, o["seeds"])
                await crawler.fetch_seed_pages(self, s.client, res, o["seeds"])
            js_note = await self._js_pass(res, f"logged in as {acct.label}", s)
            self.findings += crawler.analyse(self, res, authenticated=True)
            self.findings += await crawler.scan_scripts(self, s.client, res)
            self.findings += auth.cache_findings(self, res)
            self._auth[acct.label] = (s, res)
            self._crawl_assets(res, f"logged in as {acct.label}")
            self.details["authenticated"] = (self.details.get("authenticated", "") + f"[{acct.label}] {s.detail} | {res.summary()}{js_note}  ").strip()
        for label, (s, res) in self._auth.items():
            self.findings += await auth.anonymous_exposure(self, anon, res, label)
        if len(self._auth) >= 2:
            self.findings += await auth.cross_account(self, {k: v[0] for k, v in self._auth.items()}, {k: v[1] for k, v in self._auth.items()})
        elif len(self._auth) == 1:
            self.details["authenticated"] += " Only one working account: access-control comparison between users/roles NOT performed (needs two accounts, e.g. user and admin)."
        if not self._auth:
            self.details["authenticated"] = self.details.get("authenticated", "") + " No account could be logged in, so nothing behind the login was assessed."
        from . import access, tokens
        for label, (s, res) in self._auth.items():
            self.findings += await access.openapi_discover(self, label, s, res)
            self.findings += await access.bola_neighbours(self, label, s, res)
            self.findings += await access.anonymous_api(self, label, s, res)
            self.findings += access.jwt_findings(self, label, s)
            try:
                tokens.signed_cookies(self, s.client.cookies.jar, f"'{label}'")
                fs, note = await tokens.forge_tests(self, label, s, res)
                self.findings += fs
                self.details["authenticated"] += f" [{label}] forged-token test: {note}."
            except ScopeError:
                pass                                          # advanced profile not authorised: test not run
        if len(self._auth) >= 2:
            self.findings += await access.api_cross_account(self, {k: v[0] for k, v in self._auth.items()}, {k: v[1] for k, v in self._auth.items()})
            self.findings += await access.form_cross_account(self, {k: v[0] for k, v in self._auth.items()}, {k: v[1] for k, v in self._auth.items()})
        self.details["authenticated"] += " " + self.details.pop("access", "")
        if self.auth_cfg and self.auth_cfg.manifest and self._auth:
            from . import interaction_engine
            fs, summary, table = await interaction_engine.run(self, self._auth)
            self.findings += fs
            self.details["authenticated"] += " [" + summary + "]"
            if table:
                self.assets.append({"type": "access_matrix", "value": "identity x resource", "matrix": table})

    async def check_edge(self):
        from . import edge
        fs, note = await edge.run(self)
        self.findings += fs
        self.details["proxy-cache"] = note

    async def check_cache(self):
        from . import cachelab
        fs, note = await cachelab.run(self)
        self.findings += fs
        self.details["shared-cache"] = note

    async def check_services(self):
        from . import services
        fs, note = await services.run(self)
        self.findings += fs
        self.details["web-services"] = note

    async def check_visitor(self):
        """The page as a visitor meets it, outside scripts included. Reads only; asked for by the operator because the browser then also contacts the other sites that the page itself loads from."""
        from .. import visitor
        o = self.crawl_opts["visitor"] if isinstance(self.crawl_opts.get("visitor"), dict) else {}
        pages = [u for u, i in (self.crawl_res.pages if self.crawl_res else {}).items() if i.get("status") == 200 and "html" in i.get("ctype", "")]
        texts = self.crawl_res.texts if self.crawl_res else {}
        pages.sort(key=lambda u: not re.search(r"(?i)type=[\"']?password|card[-_ ]?num|cvv", texts.get(u, "")))         # pages where people type secrets come first

        async def fetch(u):
            try:
                r = await self.client.get(u, timeout=20)
                return r.content if r.status_code == 200 else None
            except httpx.HTTPError:
                return None
        r = await visitor.check(self.base + "/", pages[:5], online=o.get("online", True), old=o.get("old"), fetch=fetch, rules=o.get("rules", ""))
        self.findings += r["findings"]
        self.visitor_snapshot = r["snapshot"]
        for p in r["parties"]:
            self.assets.append({"type": "third_party", "value": p["host"], "loads": ", ".join(p["kinds"]), "scripts_without_lock": len(p["unlocked"]), "scripts_loaded_later": len(p["later"]), "hidden_frame": p["hidden_frame"], "source": "visitor view"})
        self.details["visitor-view"] = f"{r['verdict']}; {len(r['parties'])} outside address(es) listed" + ("; " + "; ".join(r["notes"]) if r["notes"] else "")

    async def check_first_answer(self):
        from . import cachelab
        fs, note = await cachelab.first(self, self.crawl_opts.get("seeds"))
        self.findings += fs
        self.details["cache-first-answer"] = note

    async def check_flows(self):
        from . import flows
        fs, note = await flows.run(self)
        self.findings += fs
        self.details["multi-step"] = note

    async def check_credentials(self):
        from . import credentials
        fs, note = await credentials.run(self)
        self.findings += fs
        self.details["credentials"] = note

    async def check_products(self):
        from . import products
        fs, note = await products.run(self)
        self.findings += fs
        self.details["known-products"] = note

    async def check_deep(self):
        from . import deep
        fs, note = await deep.run(self)
        self.findings += fs
        self.details["every-mode"] = note

    async def check_stateful(self):
        from . import stateful
        fs, note = await stateful.run(self)
        self.findings += fs
        self.details["stateful"] = note

    async def check_knownflaws(self):
        from . import knownflaws
        fs, note = await knownflaws.run(self)
        self.findings += fs
        self.details["library-flaws"] = note

    async def check_domxss(self):
        from . import domxss, auth
        if not self.crawl_res:
            self.details["runtime-xss"] = "no crawl result to test"
            return
        fs, note = await domxss.run(self, self.crawl_res)
        self.findings += fs
        self.details["runtime-xss"] = note
        for label, (s, res) in self._auth.items():
            fs2, note2 = await domxss.run(self, res, cookies=auth._cookie_dict(s.client))
            self.findings += fs2
            self.details["runtime-xss"] += f" | signed in as {label}: {note2}"

    async def check_probes(self):
        from . import probes
        sources = [("anonymous", self.client, self.crawl_res)] if self.crawl_res else []
        sources += [(f"logged in as {k}", s.client, r) for k, (s, r) in self._auth.items()]
        n = pf = 0
        from . import seedchecks as _sc
        guessed = 0
        from . import stateful
        mined = 0
        for _, _, res in sources:
            mined += stateful.mine_scripts(res, self.base, stateful.inline_scripts(res) + [(self.base + "/", t) for t in self.js_texts])
        for label, cl, res in sources:
            try:
                self.findings += await _sc.discover_paths(self, cl, res, label)
            except Exception as e:  # noqa: BLE001 - discovery is a bonus; failure is recorded
                self.details["param-probes"] = self.details.get("param-probes", "") + f" | path discovery failed: {type(e).__name__}"
            try:
                guessed += await _sc.guess_params(self, cl, res)
            except Exception:  # noqa: BLE001 - parameter guessing is a bonus; failure is reported below
                pass
        from .stateful import privileged
        seen_plain = False
        people = []
        for label, cl, res in sources:                                 # two ordinary accounts see the same pages: the second one is needed for access control, not for injection tests
            k = label.replace("logged in as ", "")
            plain = label != "anonymous" and not privileged(self, k, self._auth[k][0].account.username)
            if not (plain and seen_plain):
                people.append((label, cl, res))
            seen_plain = seen_plain or plain
        for label, cl, res in people:
            await self.keep_signed_in()
            fs = await probes.run(self, cl, res, label)
            self.findings += fs
            n += len(probes.targets(res))
            self.findings += await probes.path_probes(self, cl, res, label)
            fs2, nf = await probes.run_forms(self, cl, res, label)
            self.findings += fs2
            pf += nf
            self.findings += await probes.header_probes(self, cl, res, label)
            try:
                self.findings += await _sc.idor_enumeration(self, cl, res, label)
                self.findings += await _sc.action_verbs(self, cl, res)
            except Exception as e:  # noqa: BLE001
                self.details["param-probes"] = self.details.get("param-probes", "") + f" | enumeration checks failed: {type(e).__name__}"
            if label == "anonymous":
                from . import seedchecks
                try:
                    self.findings += await seedchecks.known_cves(self, cl, res)
                except Exception as e:  # noqa: BLE001
                    self.details["param-probes"] = self.details.get("param-probes", "") + f" | known-CVE checks failed: {type(e).__name__}"
                for fn in (seedchecks.anon_openapi, seedchecks.cors_paths, seedchecks.page_headers, seedchecks.sensitive_responses, seedchecks.post_throttle):
                    try:
                        self.findings += await (fn(self, cl, res) if fn is not seedchecks.post_throttle else fn(self, cl, res, label))
                    except Exception as e:  # noqa: BLE001 - never silent: recorded in the check detail
                        self.details["param-probes"] = self.details.get("param-probes", "") + f" | {fn.__name__} failed: {type(e).__name__}"
            fs3, nf3 = await probes.run_posts(self, cl, res, label)
            self.findings += fs3
            pf += nf3
        self.details["param-probes"] = (f"{mined} endpoints read from the site's own scripts; " if mined else "") + (f"{guessed} parameter names guessed on crawled pages (answered differently with them); " if guessed else "") + (f"{n} parameters tested (GET only, one harmless value each)" if n else "no parameters found to test") + (f"; {pf} POST forms tested (write tests approved)" if pf else "; POST forms NOT tested (needs approved write tests)")

    async def keep_signed_in(self):
        """Tests can end a session (a site may drop it after an error, or a page may log the user out). A test that then runs as a visitor would look like a clean result:
        sign in again, and say so."""
        from . import auth
        for label, (s, res) in self._auth.items():
            acct = s.account
            if not (acct.username and acct.password) or not s.landing:
                continue
            r = await self.get(s.landing, client=s.client)
            if r is not None and r.status_code < 400 and not auth._is_login_like(r.text[:300_000]):
                continue
            if self._relogins.get(label, 0) >= 6:                      # an account that keeps losing its session is reported, not hammered
                self.details["authenticated-again"] = f"'{label}' lost its session too often: later tests may have run signed out"
                continue
            self._relogins[label] = self._relogins.get(label, 0) + 1
            n = await auth.login(self, self.auth_cfg, acct, self.crawl_res.forms if self.crawl_res else [])
            if n.ok and n.client:
                s.client.cookies.clear()
                for c in n.client.cookies.jar:
                    s.client.cookies.jar.set_cookie(c)
                if n.client.headers.get("authorization"):
                    s.client.headers["authorization"] = n.client.headers["authorization"]
                if n.token:
                    s.token = n.token
            if n.client:
                await n.client.aclose()

    async def fresh_headers(self) -> tuple[dict, str]:
        """A NEW login for the first working account, as request headers for an external scanner (ZAP).
        The audit's own session may already be logged out by the logout test. Returns ({}, reason) when impossible.
        Costs one more login attempt for an account that already logged in successfully."""
        from . import auth
        if not self.auth_cfg or not self._auth:
            return {}, "no account logged in successfully"
        label = next(iter(self._auth))
        acct = next(a for a in self.auth_cfg.accounts if a.label == label)
        anon_forms = self.crawl_res.forms if self.crawl_res else []
        s = await auth.login(self, self.auth_cfg, acct, anon_forms)
        try:
            if not s.ok:
                return {}, f"re-login for '{label}' failed: {s.detail}"
            hdr = {}
            ck = ";".join(f"{c.name}={c.value}" for c in s.client.cookies.jar)
            if ck:
                hdr["Cookie"] = ck
            for k, v in s.client.headers.items():
                if k.lower() == "authorization":
                    hdr["Authorization"] = v
                elif k.lower() == "cookie":                      # operator-supplied session cookie
                    hdr["Cookie"] = (hdr.get("Cookie", "") + ";" + v.replace("; ", ";")).strip(";")
            return hdr, label
        finally:
            if s.client:
                await s.client.aclose()

    async def _finish_auth(self):
        """Run last: logging out ends the test account's session."""
        from . import auth
        for label, (s, res) in self._auth.items():
            protected = next((u for u in res.pages if self.crawl_res is None or u not in self.crawl_res.pages), s.landing)
            self.findings += await auth.logout_check(self, s, protected)

    def _tech(self) -> list[str]:
        h, t = self.home.headers, self.home_text
        tech = []
        for k in ("server", "x-powered-by", "x-generator", "x-aspnet-version", "x-jenkins", "x-owa-version"):
            if h.get(k):
                tech.append(f"{k}: {h[k]}")
        m = re.search(r'<meta[^>]{1,300}name=["\']generator["\'][^>]{1,300}content=["\']([^"\']+)', t, re.I)
        if m:
            tech.append("generator: " + m.group(1))
        for label, rx in (("confluence version", r'<meta[^>]{1,200}name="ajs-version-number"[^>]{1,200}content="([\d.]+)"' if "onfluence" in t else r"(?!)"), ("teamcity version", r"TeamCity(?:</a>)?\s+(?:Enterprise|Professional)?\s*(?:Version )?(\d{4}\.\d+(?:\.\d+)?)"),
                          ("grafana version", r'"buildInfo":\{[^}]*"version":"([\d.]+)')):
            m = re.search(rx, t)
            if m:
                tech.append(f"{label}: {m.group(1)}")
        if "wp-content" in t:
            tech.append("WordPress")
        return tech

    # ----- checks -----------------------------------------------------------
    async def check_headers(self):
        h = {k.lower(): v for k, v in self.home.headers.items()}
        is_https = self.base.startswith("https")
        for name, (title, sev, cwe, impact, fix) in SEC_HEADERS.items():
            if name == "strict-transport-security" and not is_https:
                continue
            if name == "content-security-policy" or name == "permissions-policy" or name == "referrer-policy" or name == "x-content-type-options" or name == "strict-transport-security":
                if name not in h:
                    self.add(title=title, category="security-headers", severity=sev, url=self.base + "/",
                             evidence=f"Header '{name}' absent from response (HTTP {self.home.status_code}).",
                             confidence="high", verification=CONF, impact=impact, remediation=fix, cwe=[cwe],
                             rule_id=f"hdr:{name}:missing")
        csp = h.get("content-security-policy", "")
        # clickjacking: XFO or CSP frame-ancestors
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            self.add(title="Clickjacking protection missing (no X-Frame-Options / frame-ancestors)", category="security-headers",
                     severity="medium", url=self.base + "/", evidence="Neither X-Frame-Options nor CSP frame-ancestors present.",
                     confidence="high", verification=CONF, cwe=["CWE-1021"], rule_id="hdr:clickjacking:missing",
                     impact="The site can be framed by an attacker page to trick users into clicking.",
                     remediation="Send 'Content-Security-Policy: frame-ancestors 'self'' (and X-Frame-Options: SAMEORIGIN for legacy).")
        if csp:
            weak = [x for x in ("'unsafe-inline'", "'unsafe-eval'") if x in csp]
            if re.search(r"(script-src|default-src)[^;]*(\s\*|\shttps?:\s|\sdata:)", csp):
                weak.append("wildcard/scheme-wide source")
            if weak:
                self.add(title="Weak Content-Security-Policy", category="security-headers", severity="low", url=self.base + "/",
                         evidence=f"CSP contains: {', '.join(weak)}", confidence="high", verification=CONF, cwe=["CWE-693"],
                         rule_id="hdr:csp:weak", remediation="Remove unsafe-inline/unsafe-eval and wildcards; use nonces or hashes.",
                         impact="CSP provides reduced protection against XSS.")
        hsts = h.get("strict-transport-security", "")
        m = re.search(r"max-age=(\d+)", hsts)
        if hsts and m and int(m.group(1)) < 15552000:
            self.add(title="HSTS max-age too short", category="security-headers", severity="low", url=self.base + "/",
                     evidence=hsts, confidence="high", verification=CONF, cwe=["CWE-319"], rule_id="hdr:hsts:short",
                     remediation="Use max-age of at least 15552000 (6 months), ideally 31536000.")

    async def check_disclosure(self):
        h = self.home.headers
        for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
            v = h.get(k)
            if v and re.search(r"\d+\.\d+", v):
                self.add(title=f"Software version disclosed in '{k}' header", category="info-disclosure", severity="low",
                         url=self.base + "/", evidence=f"{k}: {v}", confidence="high", verification=CONF, cwe=["CWE-200"],
                         rule_id=f"disc:{k}", impact="Helps attackers pick exploits for the exact version.",
                         remediation="Suppress version banners (e.g. ServerTokens Prod, expose_php=Off, remove X-Powered-By).")
        m = re.search(r'<meta[^>]{1,300}name=["\']generator["\'][^>]{1,300}content=["\']([^"\']+)', self.home_text, re.I)
        if m and re.search(r"\d+\.\d+", m.group(1)):
            self.add(title="CMS/generator version disclosed in HTML", category="info-disclosure", severity="low", url=self.base + "/",
                     evidence=m.group(0)[:200], confidence="high", verification=CONF, cwe=["CWE-200"], rule_id="disc:generator",
                     remediation="Remove the generator meta tag and keep the CMS patched.")
        for m in re.finditer(r"<!--(.*?)-->", self.home_text, re.S):
            c = m.group(1)
            if re.search(r"(?i)password|todo|fixme|api[_-]?key|secret|internal|staging|debug", c) and len(c) < 400:
                self.add(title="Sensitive-looking HTML comment", category="info-disclosure", severity="info", url=self.base + "/",
                         evidence=redact(c.strip(), 40), confidence="low", verification=MANUAL, rule_id="disc:html-comment")
                break

    async def check_cookies(self):
        from . import tokens
        tokens.signed_cookies(self, self.client.cookies.jar)
        https = self.base.startswith("https")
        raw = self.home.headers.get_list("set-cookie")
        for sc in raw:
            name = sc.split("=", 1)[0].strip()
            low = sc.lower()
            sess = bool(re.search(r"(?i)sess|auth|token|sid|jwt|login|csrf", name))
            issues = []
            if https and "secure" not in low:
                issues.append("Secure")
            if "httponly" not in low and (sess or True):
                issues.append("HttpOnly")
            if "samesite" not in low:
                issues.append("SameSite")
            if issues:
                sev = "medium" if sess and ("Secure" in issues or "HttpOnly" in issues) else "low"
                self.add(title=f"Cookie '{name}' missing {'/'.join(issues)} flag", category="cookies", severity=sev,
                         url=self.base + "/", evidence=f"Set-Cookie: {name}=… ; flags observed: {low.split(';', 1)[1] if ';' in low else '(none)'}",
                         confidence="high", verification=CONF, cwe=["CWE-614" if "Secure" in issues else "CWE-1004"],
                         rule_id=f"cookie:{name}:{'-'.join(issues)}",
                         impact="Cookie can be stolen via XSS (HttpOnly), sent over plaintext (Secure) or abused cross-site (SameSite).",
                         remediation="Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.")

    async def check_https_redirect(self):
        if not self.base.startswith("https"):
            try:                                              # the address was given as http://, but the site may send everybody on to https
                self.g.check_url(self.base + "/")
                async with httpx.AsyncClient(timeout=10, follow_redirects=False) as c:
                    r = await c.get(self.base + "/")
                if r.is_redirect and r.headers.get("location", "").lower().startswith("https://"):
                    self.details["https-redirect"] = "every visitor is sent on to https; start AEGIS with the https:// address to have the certificate checked"
                    return
            except httpx.HTTPError:
                pass
            self.add(title="Site served over plain HTTP (no HTTPS)", category="tls", severity="high", url=self.base + "/",
                     evidence=f"{self.base} responded without TLS.", confidence="high", verification=CONF, cwe=["CWE-319"],
                     rule_id="tls:no-https", remediation="Deploy a TLS certificate (Let's Encrypt is free) and redirect all HTTP to HTTPS.",
                     impact="All traffic including credentials can be read/modified in transit.")
            return
        plain = "http://" + self.base[len("https://"):]
        self.g.check_url(plain)
        await self.g.throttle()
        try:
            r = await self.client.get(plain + "/", follow_redirects=False)
        except httpx.HTTPError:
            return                                     # port 80 closed: acceptable
        loc = r.headers.get("location", "")
        if not (r.is_redirect and loc.startswith("https://")):
            self.add(title="HTTP does not redirect to HTTPS", category="tls", severity="medium", url=plain + "/",
                     evidence=f"GET {plain}/ -> {r.status_code} {loc}", confidence="high", verification=CONF, cwe=["CWE-319"],
                     rule_id="tls:no-redirect", remediation="301-redirect all http:// requests to https:// and enable HSTS.",
                     impact="Users typing the bare domain stay on an interceptable connection.")

    async def check_tls(self):
        if not self.base.startswith("https"):
            return
        p = urlparse(self.base)
        host, port = p.hostname, p.port or 443
        self.g.check_host(host, "tls-handshake")

        def probe(minv=None, maxv=None, verify=True):
            ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()  # nosec B323 - only used for legacy-protocol probing
            try:
                if minv: ctx.minimum_version = minv
                if maxv: ctx.maximum_version = maxv
                if not verify:
                    ctx.set_ciphers("ALL:@SECLEVEL=0")
            except (ssl.SSLError, ValueError):
                return None, "unsupported-locally"
            try:
                with socket.create_connection((host, port), timeout=8) as s:
                    with ctx.wrap_socket(s, server_hostname=host) as ss:        # read everything while the connection is open
                        return {"cert": ss.getpeercert() or _read_cert(ss.getpeercert(binary_form=True)), "version": ss.version()}, None
            except ssl.SSLCertVerificationError as e:
                return None, f"cert:{e.verify_message}"
            except Exception as e:
                return None, f"{type(e).__name__}"

        loop = asyncio.get_running_loop()
        ss, err = await loop.run_in_executor(None, probe)
        if err and err.startswith("cert:"):
            self.add(title="TLS certificate failed validation", category="tls", severity="high", url=self.base,
                     evidence=err[5:], confidence="high", verification=CONF, cwe=["CWE-295"], rule_id="tls:cert-invalid",
                     remediation="Install a valid, trusted certificate covering this hostname with full chain.",
                     impact="Browsers show warnings; users can be MITM'd.")
            ss, _ = await loop.run_in_executor(None, lambda: probe(verify=False))
        if ss:
            cert = ss["cert"]
            if cert.get("notAfter"):
                exp = ssl.cert_time_to_seconds(cert["notAfter"])
                days = int((exp - time.time()) / 86400)
                if days < 0:
                    self.add(title="TLS certificate expired", category="tls", severity="high", url=self.base,
                             evidence=f"notAfter={cert['notAfter']}", confidence="high", verification=CONF, rule_id="tls:expired",
                             remediation="Renew the certificate and automate renewal (certbot/ACME).", cwe=["CWE-298"])
                elif days < 21:
                    self.add(title=f"TLS certificate expires in {days} days", category="tls", severity="medium", url=self.base,
                             evidence=f"notAfter={cert['notAfter']}", confidence="high", verification=CONF, rule_id="tls:expiring",
                             remediation="Renew now and automate renewal.")
            if ss["version"] in ("TLSv1", "TLSv1.1"):
                self.add(title=f"Negotiated legacy protocol {ss['version']}", category="tls", severity="high", url=self.base,
                         evidence=ss["version"], confidence="high", verification=CONF, rule_id="tls:legacy-negotiated")
        # legacy protocol acceptance
        for label, ver in (("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)), ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None))):
            if ver is None:
                continue
            s2, e2 = await loop.run_in_executor(None, lambda v=ver: probe(v, v, verify=False))
            if s2:
                self.add(title=f"Server accepts deprecated {label}", category="tls", severity="medium", url=self.base,
                         evidence=f"Handshake succeeded using only {label}", confidence="high", verification=CONF,
                         cwe=["CWE-326"], rule_id=f"tls:accepts-{label}",
                         remediation="Disable TLS 1.0/1.1; allow TLS 1.2 and 1.3 only.",
                         impact="Vulnerable to downgrade and protocol attacks; fails PCI-DSS.")
            elif e2 == "unsupported-locally":
                self.checks.append(CheckRecord(f"tls-legacy-{label}", "tls", "skipped", "local OpenSSL cannot test this; use testssl.sh"))

    async def check_html(self):
        t = self.home_text
        if self.base.startswith("https"):
            mixed = set(re.findall(r'(?:src|href|action)=["\'](http://[^"\']+)', t, re.I))
            mixed = {m for m in mixed if not re.search(r"w3\.org|schema\.org|xmlns", m)}
            active = [m for m in mixed if re.search(r"\.(js|css)(\?|$)|iframe", m, re.I)]
            if mixed:
                self.add(title="Mixed content: HTTP resources on an HTTPS page", category="frontend",
                         severity="medium" if active else "low", url=self.base + "/",
                         evidence="\n".join(sorted(mixed)[:5]), confidence="high", verification=CONF, cwe=["CWE-311"],
                         rule_id="html:mixed-content", remediation="Load every resource over https:// (or protocol-relative/relative URLs).")
        forms = re.findall(r"<form\b[^>]*>(.*?)</form>", t, re.S | re.I)
        for m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", t, re.S | re.I):
            attrs, body = m.group(1), m.group(2)
            action = re.search(r'action=["\']([^"\']*)', attrs, re.I)
            method = (re.search(r'method=["\']([^"\']*)', attrs, re.I) or [None, "get"])[1].lower()
            if action and action.group(1).startswith("http://") and self.base.startswith("https"):
                self.add(title="Form submits to an insecure HTTP URL", category="frontend", severity="high", url=self.base + "/",
                         evidence=action.group(0), confidence="high", verification=CONF, cwe=["CWE-319"], rule_id="html:form-http")
            if re.search(r'type=["\']password', body, re.I):
                if method == "get":
                    self.add(title="Password field in a form using GET", category="frontend", severity="high", url=self.base + "/",
                             evidence="<form method=get> contains password input", confidence="high", verification=CONF, cwe=["CWE-598"], rule_id="html:pw-get")
                if not self.base.startswith("https"):
                    pass  # already reported as no-https
            if method == "post" and not re.search(r'(?i)csrf|_token|authenticity|nonce|xsrf', body):
                self.add(title="POST form without visible anti-CSRF token", category="frontend", severity="low", url=self.base + "/",
                         evidence=f"<form{attrs[:120]}>", confidence="low", verification=MANUAL, cwe=["CWE-352"], rule_id="html:no-csrf-token",
                         description="Token may be sent as a header or rely on SameSite cookies; verify manually.",
                         remediation="Use per-session anti-CSRF tokens and SameSite=Lax/Strict cookies.")
        scripts = re.findall(r"<script\b[^>]*\bsrc=[\"']([^\"']+)[\"'][^>]*>", t, re.I)
        for m in re.finditer(r"<(script|link)\b([^>]*)>", t, re.I):
            tag, attrs = m.group(1).lower(), m.group(2)
            url = re.search(r'(?:src|href)=["\']([^"\']+)', attrs, re.I)
            if not url or (tag == "link" and "stylesheet" not in attrs.lower()):
                continue
            u = urljoin(self.base + "/", url.group(1))
            if urlparse(u).hostname and urlparse(u).hostname != self.host and "integrity=" not in attrs.lower():
                self.add(title=f"Third-party {'script' if tag == 'script' else 'stylesheet'} without Subresource Integrity",
                         category="frontend", severity="low", url=u, evidence=m.group(0)[:200], confidence="high",
                         verification=CONF, cwe=["CWE-829"], rule_id=f"html:no-sri:{urlparse(u).hostname}",
                         impact="If the third-party host is compromised, malicious code runs on your site.",
                         remediation="Add integrity=\"sha384-…\" crossorigin=\"anonymous\" or self-host the file.")
        self._scripts = [urljoin(self.base + "/", s) for s in scripts]

    async def check_js(self):
        urls = getattr(self, "_scripts", [])[:25]
        seen_lib = set()
        for u in urls:
            for rx, name, fixed, sev, cves in OUTDATED_LIBS:
                m = rx.search(u)
                if m and (name, u) not in seen_lib:
                    seen_lib.add((name, u))
                    ver = m.group(0)
                    outdated = True
                    if fixed:
                        try:
                            nums = tuple(int(x) for x in m.groups()[:3])
                            outdated = nums < fixed
                        except (ValueError, TypeError):
                            outdated = True
                    elif name == "Bootstrap":
                        nums = tuple(int(x) for x in m.groups()[:3])
                        outdated = nums < (3, 4, 1) or ((4,) <= nums < (4, 3, 1))
                    if outdated:
                        self.add(title=f"Outdated JavaScript library: {name}", category="vulnerable-dependency", severity=sev, url=u,
                                 evidence=f"matched '{ver}' in script URL", confidence="medium", verification=LIKELY,
                                 cve=cves, cwe=["CWE-1104"], rule_id=f"lib:{name}:{ver}",
                                 impact="Known client-side vulnerabilities (e.g. XSS) may be exploitable.",
                                 remediation=f"Upgrade {name} to a current supported release.")
        # inline + external script bodies: secrets, source maps
        for u in [self.base + "/"] + [x for x in urls if urlparse(x).hostname == self.host]:
            if u == self.base + "/":
                body = self.home_text
            else:
                r = await self.get(u)
                if not r or r.status_code != 200:
                    continue
                body = r.text[:1_500_000]
                self.js_texts.append(body)
            for name, (rx, sev) in SECRET_PATTERNS.items():
                for m in list(rx.finditer(body))[:2]:
                    val = m.group(1) if name.startswith("Hard-coded") else m.group(0)
                    if name.startswith("Hard-coded") and re.search(r"(?i)^(password|your|example|xxxx|changeme|\*+|<)", val):
                        continue
                    if public_by_design(val, body):
                        continue
                    self.add(title=f"Possible secret in client-side code: {name}", category="secrets-exposure", severity=sev, url=u,
                             evidence=redact(val), confidence="medium", verification=LIKELY, cwe=["CWE-798"],
                             rule_id=f"secret:{name}:{hashlib.sha1(val.encode(), usedforsecurity=False).hexdigest()[:8]}",
                             impact="Anything shipped to the browser is public. Credentials here must be treated as compromised.",
                             remediation="Revoke/rotate the secret, move the operation server-side, restrict any public keys (HTTP referrer/API restrictions).")
            sm = re.search(r"//[#@]\s*sourceMappingURL=(\S+)", body)
            if sm and u != self.base + "/" and not sm.group(1).startswith("data:"):
                mu = urljoin(u, sm.group(1))
                if urlparse(mu).hostname == self.host:
                    r = await self.get(mu)
                    if r and r.status_code == 200 and '"sources"' in r.text[:5000]:
                        self.add(title="JavaScript source map publicly accessible", category="info-disclosure", severity="low", url=mu,
                                 evidence=f"{mu} returned a valid source map", confidence="high", verification=CONF, cwe=["CWE-540"],
                                 rule_id="js:sourcemap", impact="Original source code, comments and internal paths are exposed.",
                                 remediation="Do not deploy .map files to production (or restrict them to authenticated developers).")
            for ep in set(re.findall(r"""["'](/(?:api|v\d|rest|graphql|admin)[A-Za-z0-9_\-/{}.]*)["']""", body)):
                self.assets.append({"type": "endpoint", "value": urljoin(self.base, ep), "source": "js"})

    async def check_dns(self):
        import dns.resolver
        domain = self.host
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", domain):
            return
        parts = domain.split(".")
        apex = ".".join(parts[-2:]) if len(parts) >= 2 else domain   # naive apex; fine for .com/.my etc., documented limitation
        if len(parts) >= 3 and parts[-2] in ("com", "co", "org", "net", "gov", "edu"):
            apex = ".".join(parts[-3:])
        self.g.check_host(domain, "dns")
        res = dns.resolver.Resolver(); res.lifetime = 6

        def txt(name):
            try:
                return [b"".join(r.strings).decode() for r in res.resolve(name, "TXT")]
            except Exception:
                return []
        def has_mx():
            try:
                return bool(res.resolve(apex, "MX"))
            except Exception:
                return False
        loop = asyncio.get_running_loop()
        spf = [t for t in await loop.run_in_executor(None, txt, apex) if t.lower().startswith("v=spf1")]
        dmarc = [t for t in await loop.run_in_executor(None, txt, "_dmarc." + apex) if t.lower().startswith("v=dmarc1")]
        mail = await loop.run_in_executor(None, has_mx)
        if mail or spf:
            if not spf:
                self.add(title="No SPF record", category="dns-email", severity="medium", asset=apex, url=apex, evidence=f"No v=spf1 TXT at {apex}",
                         confidence="high", verification=CONF, cwe=["CWE-358"], rule_id="dns:spf-missing",
                         impact="Anyone can more easily spoof email from this domain.", remediation="Publish an SPF record listing legitimate senders ending in -all or ~all.")
            elif re.search(r"\+all\b|\s\?all\b", spf[0]):
                self.add(title="SPF record is permissive", category="dns-email", severity="high", asset=apex, url=apex, evidence=spf[0],
                         confidence="high", verification=CONF, rule_id="dns:spf-permissive", remediation="End SPF with -all or ~all, never +all.")
            if not dmarc:
                self.add(title="No DMARC record", category="dns-email", severity="medium", asset=apex, url="_dmarc." + apex,
                         evidence=f"No v=DMARC1 TXT at _dmarc.{apex}", confidence="high", verification=CONF, cwe=["CWE-358"],
                         rule_id="dns:dmarc-missing", impact="Spoofed email is not rejected/quarantined; no reporting.",
                         remediation="Publish _dmarc TXT: v=DMARC1; p=quarantine; rua=mailto:… then move to p=reject.")
            elif re.search(r"p=none", dmarc[0], re.I):
                self.add(title="DMARC policy is monitor-only (p=none)", category="dns-email", severity="low", asset=apex, url="_dmarc." + apex,
                         evidence=dmarc[0], confidence="high", verification=CONF, rule_id="dns:dmarc-none",
                         remediation="After reviewing reports, move to p=quarantine then p=reject.")
        try:
            caa = await loop.run_in_executor(None, lambda: bool(res.resolve(apex, "CAA")))
        except Exception:
            caa = False
        if not caa:
            self.add(title="No CAA record", category="dns-email", severity="info", asset=apex, url=apex,
                     evidence="No CAA records", confidence="high", verification=INFO, rule_id="dns:caa-missing",
                     remediation="Add CAA records restricting which CAs may issue certificates.")

    async def check_cors(self):
        evil = "https://aegis-evil.example"
        r = await self.get(self.base + "/", headers={"Origin": evil})
        if not r:
            return
        acao = r.headers.get("access-control-allow-origin", "")
        acac = r.headers.get("access-control-allow-credentials", "").lower() == "true"
        if acao == evil and acac:
            self.add(title="CORS reflects arbitrary Origin with credentials", category="cors", severity="high", url=self.base + "/",
                     evidence=f"Origin: {evil} -> ACAO: {acao}; ACAC: true", confidence="high", verification=CONF, cwe=["CWE-942"],
                     rule_id="cors:reflect-creds", impact="Any website can read authenticated responses on behalf of a logged-in user.",
                     remediation="Validate Origin against a fixed allowlist; never reflect it when credentials are allowed.")
        elif acao == evil:
            self.add(title="CORS reflects arbitrary Origin", category="cors", severity="low", url=self.base + "/",
                     evidence=f"Origin: {evil} -> ACAO: {acao}", confidence="high", verification=CONF, cwe=["CWE-942"], rule_id="cors:reflect",
                     remediation="Use an explicit allowlist of trusted origins.")
        elif acao == "*" and acac:
            self.add(title="CORS wildcard with credentials header", category="cors", severity="medium", url=self.base + "/",
                     evidence="ACAO: * with ACAC: true", confidence="high", verification=CONF, rule_id="cors:wildcard-creds")
        elif acao == "*":
            self.add(title="CORS allows any website to read responses (Access-Control-Allow-Origin: *)", category="cors", severity="low", url=self.base + "/",
                     evidence=f"Origin: {evil} -> ACAO: *", confidence="high", verification=CONF, cwe=["CWE-942"], rule_id="cors:wildcard",
                     impact="Any website can read this site's responses from a visitor's browser. Harmless for fully public data; harmful if any endpoint returns data that depends on who is asking (use of cookies is blocked by browsers, but tokens kept in scripts are not).",
                     remediation="Allow only the origins that need it (an explicit list) on API routes, and never '*' on routes that return non-public data.")
        r2 = await self.get(self.base + "/", headers={"Origin": "null"})
        if r2 and r2.headers.get("access-control-allow-origin") == "null":
            self.add(title="CORS allows the 'null' origin", category="cors", severity="medium", url=self.base + "/",
                     evidence="Origin: null -> ACAO: null", confidence="high", verification=CONF, cwe=["CWE-942"], rule_id="cors:null",
                     remediation="Never allow the null origin; sandboxed iframes and local files can use it.")

    async def check_malware_page(self):
        from . import malware
        seen = set()
        for text, url in [(self.home_text, self.base + "/")] + [(t, self.base + "/(script)") for t in self.js_texts]:
            for f in malware.scan_page(text, url, self.host):
                if f.rule_id not in seen:
                    seen.add(f.rule_id)
                    self.findings.append(f)
        from .. import phishing
        for url, text in {self.base + "/": self.home_text, **(self.crawl_res.texts if self.crawl_res else {})}.items():
            for rule, title, ev in phishing.page_signs(url, text) if "password" in (text or "") else []:
                if rule not in seen:
                    seen.add(rule)
                    self.findings.append(Finding(title=title, category="phishing", severity="high", asset=self.host, url=url, source="aegis-phishing", rule_id=f"{rule}:{urlparse(url).path}", confidence="medium",
                                                 verification=V.NEEDS_MANUAL.value, cwe=["CWE-506"], evidence=ev, impact="Passwords typed here may go to a criminal. A hacked site often hosts such a page without the owner knowing.",
                                                 remediation="If this is not your own sign-in partner: take the page offline, look for other files changed on the same day, change the server's passwords and warn the people who used it."))

    async def check_api_exposure(self):
        from . import apiexpo
        await apiexpo.check(self)

    async def check_cloud_buckets(self):
        from . import cloud
        await cloud.check_buckets(self)

    async def check_dangling_dns(self):
        from . import cloud
        await cloud.check_dangling_dns(self)

    async def check_ratelimit_burst(self):
        from . import ratelimit
        await ratelimit.check_burst(self)

    async def check_ratelimit_login(self):
        from . import ratelimit
        await ratelimit.check_login(self)

    async def _baseline404(self):
        if self._soft404 is None:
            r = await self.get(f"{self.base}/aegis-{secrets.token_hex(6)}")
            self._soft404 = (r.status_code, len(r.content)) if r else (404, 0)
        return self._soft404

    async def check_product(self):
        from .. import identify
        seen = await identify.look(self.get, self.base)
        if seen:
            self.assets.append({"type": "http_service", "value": self.base, "status": self.home.status_code, "server": "", "tech": seen})
            self.add(title=f"The site tells every visitor which product and version it runs: {', '.join(seen)}", category="info-disclosure", severity="info", url=self.base + "/", evidence=", ".join(seen), confidence="high",
                     verification=INFO, rule_id="product:version", cwe=["CWE-200"], remediation="Keep the product up to date, and hide the version where the product allows it.")
        self.details["product-version"] = ", ".join(seen) or f"none of {len({r[0] for r in identify.RULES})} well-known product pages answered"

    async def check_exposed(self):
        b_status, b_len = await self._baseline404()
        sem = asyncio.Semaphore(4)

        async def probe(path, sig, title, sev, impact):
            async with sem:
                r = await self.get(self.base + path)
            if not r or r.status_code != 200:
                return
            body = r.text[:200_000]
            if b_status == 200 and abs(len(r.content) - b_len) < 30:
                return                                   # soft-404 page
            if path == "/.well-known/security.txt":
                return
            if sig and not re.search(sig, body, re.I | re.M):
                return
            if "text/html" in r.headers.get("content-type", "") and path.endswith((".sql", ".bak", "~", ".env", ".git/config", ".htpasswd")):
                return                                   # HTML error page masquerading
            self.add(title=title, category="exposed-files", severity=sev, url=self.base + path,
                     evidence=f"GET {path} -> 200; matched signature; {len(r.content)} bytes, preview (values masked): {safe_preview(body)}",
                     confidence="high", verification=CONF, impact=impact, cwe=["CWE-538"], rule_id=f"exposed:{path}",
                     remediation="Remove the file from the web root or deny access at the web server; rotate any credentials it contained.")
        await asyncio.gather(*(probe(*e) for e in EXPOSED))
        sec = await self.get(self.base + "/.well-known/security.txt")
        if not sec or sec.status_code != 200 or "contact:" not in sec.text.lower():
            self.add(title="No security.txt (vulnerability disclosure contact)", category="info-disclosure", severity="info",
                     url=self.base + "/.well-known/security.txt", evidence="Not found", confidence="high", verification=INFO,
                     rule_id="exposed:security.txt", remediation="Publish /.well-known/security.txt with a Contact: field (RFC 9116).")

    async def check_methods(self):
        r = await self.get(self.base + "/", method="OPTIONS")
        allow = (r.headers.get("allow", "") if r else "").upper()
        risky = [m for m in ("TRACE", "PUT", "DELETE", "CONNECT", "PROPFIND") if m in allow]
        if risky:
            self.add(title=f"Risky HTTP methods advertised: {', '.join(risky)}", category="http-methods", severity="low",
                     url=self.base + "/", evidence=f"Allow: {allow}", confidence="medium", verification=MANUAL, cwe=["CWE-650"],
                     rule_id="methods:risky", remediation="Disable unused methods at the web server/proxy.")
        t = await self.get(self.base + "/", method="TRACE")
        if t and t.status_code == 200 and "TRACE" in t.text[:200]:
            self.add(title="HTTP TRACE enabled", category="http-methods", severity="low", url=self.base + "/",
                     evidence="TRACE echoed request", confidence="high", verification=CONF, cwe=["CWE-693"], rule_id="methods:trace",
                     remediation="Disable TRACE (TraceEnable off / limit_except).")

    async def check_dirlist(self):
        for p in ("/uploads/", "/images/", "/assets/", "/static/", "/backup/", "/backups/", "/files/", "/ftp/", "/download/", "/downloads/", "/public/", "/logs/", "/wp-content/uploads/"):
            r = await self.get(self.base + p)
            if r and r.status_code == 200 and re.search(r"<title>Index of /|Directory listing for /|<h1>Index of|<title>listing directory /", r.text[:2000], re.I):
                self.add(title="Directory listing enabled", category="exposed-files", severity="medium", url=self.base + p,
                         evidence="Response contains an 'Index of' listing", confidence="high", verification=CONF, cwe=["CWE-548"],
                         rule_id=f"dirlist:{p}", remediation="Disable autoindex (Options -Indexes / autoindex off).",
                         impact="Attackers can browse and download every file in the folder.")

    async def check_graphql(self):
        for p in ("/graphiql", "/graphql/playground", "/playground", "/altair", "/voyager", "/graphql/console"):
            r = await self.get(self.base + p, headers={"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"})
            if r and r.status_code == 200 and re.search(r"(?i)graphiql|graphql playground|altair graphql|graphql-voyager", r.text[:200_000]):
                self.add(title=f"GraphQL IDE is publicly reachable at {p}", category="api", severity="low", url=self.base + p,
                         evidence="The page loads an interactive GraphQL query tool for anyone.", confidence="high", verification=CONF, cwe=["CWE-200"], rule_id=f"graphql:ide:{p}",
                         impact="Gives attackers a ready-made console to explore and call every query and mutation.",
                         remediation="Disable GraphiQL / Playground in production (or protect it with authentication and an IP allow-list).")
                break
        for p in ("/graphql", "/api/graphql"):
            r = await self.get(self.base + p, method="POST", json={"query": "{__schema{queryType{name}}}"})
            if r and r.status_code == 200 and "__schema" in r.text and "queryType" in r.text:
                self.add(title="GraphQL introspection enabled", category="api", severity="low", url=self.base + p,
                         evidence=r.text[:150], confidence="high", verification=CONF, cwe=["CWE-200"], rule_id="graphql:introspection",
                         impact="Full schema (types, mutations) disclosed to anonymous users.",
                         remediation="Disable introspection in production or require authentication.")
                self.assets.append({"type": "endpoint", "value": self.base + p, "source": "graphql"})
                return
