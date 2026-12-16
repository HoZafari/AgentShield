from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    input_schema: dict
    server_id: str
    version: str
    publisher: str | None = None
    digest: str | None = None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    category: str
    message: str
    evidence: str = ""


@dataclass(frozen=True)
class ScanReport:
    server_id: str
    tool_count: int
    findings: tuple[Finding, ...]
    risk_score: int
    decision: str
