from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class ThreatLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class Principal:
    subject: str
    tenant_id: str
    roles: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class Document:
    document_id: str
    tenant_id: str
    owner: str
    text: str
    classification: str = "internal"
    trusted: bool = False
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SecurityFinding:
    rule_id: str
    category: str
    severity: ThreatLevel
    evidence: str


@dataclass(frozen=True)
class RetrievalResult:
    document_id: str
    text: str
    tenant_id: str
    classification: str
    trust_status: str
    findings: tuple[SecurityFinding, ...]


@dataclass(frozen=True)
class QueryDecision:
    allowed: bool
    reason: str
    results: tuple[RetrievalResult, ...]
    findings: tuple[SecurityFinding, ...]
    risk_score: int
