"""Risk-based prioritisation.

priority (0-100) = severity_weight * verification_factor * confidence_factor
                   + exploit bonus (CISA KEV +15, public attack code +5, EPSS up to +10)
It ranks WORK, it is not a statement that a site is 'secure' or 'insecure'.
No overall security score is produced: absence of findings is never proof of security
(see coverage report).
"""
from __future__ import annotations

from .models import Finding

SEV_W = {"critical": 90, "high": 70, "medium": 45, "low": 20, "info": 5}
VER_F = {"confirmed": 1.0, "likely": 0.85, "needs_manual": 0.6, "informational": 0.5, "false_positive": 0.0}
CONF_F = {"high": 1.0, "medium": 0.9, "low": 0.75}

METHODOLOGY = (
    "Priority = severity weight (critical 90, high 70, medium 45, low 20, info 5) x verification factor "
    "(confirmed 1.0, likely 0.85, needs-manual 0.6, informational 0.5, false-positive 0) x confidence factor "
    "(high 1.0, medium 0.9, low 0.75), plus 15 if the CVE is in the CISA KEV catalogue, 5 if ready-made attack code is public (Exploit-DB or Metasploit) and up to 10 from the EPSS "
    "probability. Severity is the tool-reported or AEGIS-assigned technical severity; it does not account for the "
    "business value of the asset. The ranking orders remediation work; it is NOT a security score."
)


def priority(f: Finding) -> float:
    base = SEV_W.get(f.severity, 5) * VER_F.get(f.verification, 0.6) * CONF_F.get(f.confidence, 0.9)
    if f.kev:
        base += 15
    if f.cve and "Public attack code" in f.title + f.evidence:
        base += 5
    if f.epss:
        base += min(10.0, f.epss * 10)
    return round(min(base, 100.0), 1)


def rank(findings: list[Finding]) -> list[tuple[Finding, float]]:
    return sorted(((f, priority(f)) for f in findings), key=lambda x: -x[1])
