from __future__ import annotations
from dataclasses import dataclass
from enum import StrEnum

class Severity(StrEnum):
    LOW="low"; MEDIUM="medium"; HIGH="high"; CRITICAL="critical"

@dataclass(frozen=True)
class SecurityEvent:
    event_id: str
    source: str
    event_type: str
    actor: str
    resource: str
    timestamp: str
    source_ip: str | None = None
    attributes: dict[str, str] | None = None

@dataclass(frozen=True)
class Detection:
    rule_id: str
    title: str
    severity: Severity
    mitre_technique: str
    rationale: str

@dataclass(frozen=True)
class TriageResult:
    event_id: str
    severity: Severity
    detections: tuple[Detection, ...]
    recommended_actions: tuple[str, ...]
    requires_human_approval: bool
