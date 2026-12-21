"""Scope and authorisation enforcement.

Every outbound request/tool invocation MUST pass through ScopeGuard.check_url /
check_host. Nothing is scanned unless the target has a recorded authorisation
that has not expired, and the host is explicitly in scope.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

PROFILES = ("passive", "active_safe", "advanced")


class ScopeError(Exception):
    pass


@dataclass
class Authorisation:
    authorised_by: str                 # person/company granting permission
    statement: str                     # e.g. "Written permission dated ... ref ..."
    expires_at: float                  # epoch seconds
    profile: str = "passive"
    advanced_approved: bool = False    # explicit operator approval for profile C

    def validate(self):
        if not self.authorised_by.strip() or len(self.statement.strip()) < 10:
            raise ScopeError("Authorisation requires 'authorised_by' and a meaningful statement.")
        if self.profile not in PROFILES:
            raise ScopeError(f"Unknown profile {self.profile!r}")
        if self.profile == "advanced" and not self.advanced_approved:
            raise ScopeError("Advanced profile needs explicit operator approval.")
        if self.expires_at <= time.time():
            raise ScopeError("Authorisation has expired.")


@dataclass
class Scope:
    include_hosts: list[str]                         # exact or wildcard, e.g. *.example.com
    exclude_hosts: list[str] = field(default_factory=list)
    exclude_paths: list[str] = field(default_factory=list)   # glob on URL path
    max_rps: float = 5.0
    allow_private_ips: bool = False                  # block SSRF-by-scanner by default
    probe_cloud_names: bool = False                  # also test GUESSED bucket names (may belong to others) - opt-in


class ScopeGuard:
    def __init__(self, scope: Scope, auth: Authorisation, audit=None):
        auth.validate()
        if not scope.include_hosts:
            raise ScopeError("Scope must list at least one host.")
        self.scope, self.auth, self.audit = scope, auth, audit
        self._last = 0.0
        self._dns: dict = {}

    # --- host / url checks -------------------------------------------------
    def _match(self, host: str, patterns: list[str]) -> bool:
        host = host.lower().rstrip(".")
        return any(fnmatch.fnmatch(host, p.lower()) or host == p.lower() for p in patterns)

    def host_allowed(self, host: str) -> bool:
        if time.time() >= self.auth.expires_at:
            return False
        host = host.lower().rstrip(".")
        if self._match(host, self.scope.exclude_hosts):
            return False
        if not self._match(host, self.scope.include_hosts):
            return False
        try:
            ip = ipaddress.ip_address(host)
            if not self.scope.allow_private_ips and (ip.is_private or ip.is_loopback or ip.is_link_local):
                return False
        except ValueError:
            pass
        return True

    def _resolved_blocked(self, host: str) -> str:
        """DNS-rebinding / SSRF guard: a name on the allow-list that RESOLVES to a private, loopback, link-local (e.g. the 169.254.169.254
        cloud metadata address) or other non-public address is refused, unless the operator allowed private addresses for an internal test.
        Resolution failure is not a block (the request itself will fail). Answers are cached 5 minutes; a name that changes its answer
        between this check and the connection is a residual risk, so hosted deployments should also restrict egress at the firewall."""
        if self.scope.allow_private_ips:
            return ""
        try:
            ipaddress.ip_address(host)
            return ""                                         # a literal address was already judged in host_allowed
        except ValueError:
            pass
        now = time.time()
        hit = self._dns.get(host)
        if hit and now - hit[0] < 300:
            ips = hit[1]
        else:
            try:
                ips = sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
            except OSError:
                ips = []
            self._dns[host] = (now, ips)
        for raw in ips:
            try:
                ip = ipaddress.ip_address(raw.split("%")[0])
            except ValueError:
                continue
            ip = getattr(ip, "ipv4_mapped", None) or ip
            if not ip.is_global:
                return f"{host!r} resolves to {ip}, a non-public address"
        return ""

    def check_host(self, host: str, action: str = "access"):
        ok = self.host_allowed(host)
        blocked = self._resolved_blocked(host.lower().rstrip(".")) if ok else ""
        if blocked:
            if self.audit:
                self.audit("scope_deny", f"{action} {host}: {blocked}")
            raise ScopeError(f"Refused: {blocked}. Scanning private/internal addresses needs an explicit internal-test scope (allow_private_ips).")
        if self.audit:
            self.audit("scope_allow" if ok else "scope_deny", f"{action} {host}")
        if not ok:
            raise ScopeError(f"Host {host!r} is outside the authorised scope (or authorisation expired).")

    def check_url(self, url: str, action: str = "request"):
        p = urlparse(url)
        if p.scheme not in ("http", "https"):
            raise ScopeError(f"Scheme {p.scheme!r} not allowed")
        if not p.hostname:
            raise ScopeError("URL has no host")
        self.check_host(p.hostname, action)
        for pat in self.scope.exclude_paths:
            if fnmatch.fnmatch(p.path or "/", pat):
                raise ScopeError(f"Path {p.path!r} is excluded from scope.")

    # --- profile gating ----------------------------------------------------
    def require_profile(self, needed: str):
        order = {"passive": 0, "active_safe": 1, "advanced": 2}
        if order[self.auth.profile] < order[needed]:
            raise ScopeError(f"Operation needs profile {needed!r}, authorised profile is {self.auth.profile!r}")

    # --- rate limiting -----------------------------------------------------
    async def throttle(self):
        import asyncio
        gap = 1.0 / max(self.scope.max_rps, 0.1)
        now = time.monotonic()
        wait = self._last + gap - now
        self._last = max(now, self._last + gap)
        if wait > 0:
            await asyncio.sleep(wait)
