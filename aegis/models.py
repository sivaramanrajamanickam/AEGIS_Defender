"""Common data structures shared by every module and adapter."""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER = {s.value: i for i, s in enumerate(
    [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL])}


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Verification(str, Enum):
    CONFIRMED = "confirmed"            # AEGIS itself observed the issue directly
    LIKELY = "likely"                  # strong indicators, not directly demonstrated
    NEEDS_MANUAL = "needs_manual"      # potential; a human must verify
    INFORMATIONAL = "informational"
    FALSE_POSITIVE = "false_positive"


@dataclass
class Finding:
    title: str
    category: str                      # e.g. "security-headers", "tls", "exposed-files"
    severity: str
    asset: str                         # host or repo the finding belongs to
    source: str                        # tool / module that produced it
    url: str = ""                      # URL or file path (file:line for SAST)
    evidence: str = ""                 # raw proof (response excerpt, matched text)
    confidence: str = Confidence.MEDIUM.value
    verification: str = Verification.NEEDS_MANUAL.value
    description: str = ""
    impact: str = ""
    remediation: str = ""
    cwe: list[str] = field(default_factory=list)
    cve: list[str] = field(default_factory=list)
    cvss: float | None = None
    epss: float | None = None
    kev: bool = False
    rule_id: str = ""                  # stable identifier of the check/rule
    root_cause: str = ""               # filled by correlation (grouping key)
    sources: list[str] = field(default_factory=list)   # all tools that agree
    id: str = ""

    def __post_init__(self):
        if not self.sources:
            self.sources = [self.source]
        if not self.id:
            self.id = self.fingerprint()

    def fingerprint(self) -> str:
        """Stable identity: same rule on the same asset+location => same finding."""
        key = "|".join([self.rule_id or self.title, self.asset, self.url]).lower()
        return hashlib.sha1(key.encode(), usedforsecurity=False).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def new_id() -> str:
    return uuid.uuid4().hex[:12]
