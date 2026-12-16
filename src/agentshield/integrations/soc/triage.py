from __future__ import annotations

from agentshield.integrations.soc.detection import DetectionEngine
from agentshield.integrations.soc.models import SecurityEvent, Severity, TriageResult

ORDER = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}


class TriageService:
    def __init__(self, detector: DetectionEngine | None = None) -> None:
        self.detector = detector or DetectionEngine()

    def triage(self, event: SecurityEvent) -> TriageResult:
        findings = self.detector.evaluate(event)
        severity = max((item.severity for item in findings), key=lambda item: ORDER[item], default=Severity.LOW)
        actions: list[str] = []
        if any(item.rule_id == "SOC-AUTH-001" for item in findings):
            actions.extend(["Enrich source IP and identity context", "Apply rate limiting or conditional access after analyst validation"])
        if any(item.rule_id == "SOC-IAM-002" for item in findings):
            actions.extend(["Validate identity, device posture and travel context", "Review recent credential activity"])
        if any(item.rule_id == "SOC-ENDPOINT-003" for item in findings):
            actions.extend(["Acquire endpoint process tree and script telemetry", "Isolate endpoint only after analyst approval"])
        if any(item.rule_id == "SOC-CLOUD-004" for item in findings):
            actions.extend(["Restore audit logging through an approved change", "Review cloud control-plane activity since the last trusted event"])
        if any(item.rule_id == "SOC-DATA-001" for item in findings):
            actions.append("Quarantine malformed telemetry from automated response and validate the source schema")
        if not findings:
            actions.append("Retain event for correlation; no baseline detection matched")
        return TriageResult(event.event_id, severity, findings, tuple(actions), severity in {Severity.HIGH, Severity.CRITICAL})
