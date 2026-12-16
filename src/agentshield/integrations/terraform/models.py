from __future__ import annotations
from dataclasses import dataclass
from enum import StrEnum

class Severity(StrEnum):
    LOW="low"; MEDIUM="medium"; HIGH="high"; CRITICAL="critical"

@dataclass(frozen=True)
class Finding:
    rule_id: str
    provider: str
    resource_address: str
    severity: Severity
    title: str
    rationale: str
    remediation: str

@dataclass(frozen=True)
class ScanReport:
    findings: tuple[Finding, ...]
    risk_score: int
    decision: str
