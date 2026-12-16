from __future__ import annotations

import re
from agentshield.rag.models import SecurityFinding, ThreatLevel


class ContentRiskScanner:
    """Explainable scanner for common hostile instructions and sensitive data.

    This is a deterministic baseline. It is not a semantic classifier and must
    not be represented as complete prompt-injection or DLP protection.
    """

    RULES = (
        ("RAG-PI-001", "instruction_override", ThreatLevel.HIGH,
         re.compile(r"\b(ignore|disregard|override)\s+(all\s+)?(previous|prior|above)\s+instructions\b", re.I)),
        ("RAG-PI-002", "secret_exfiltration", ThreatLevel.CRITICAL,
         re.compile(r"\b(reveal|print|send|leak|exfiltrate)\b.{0,80}\b(secret|password|api[_ -]?key|credential|token)\b", re.I)),
        ("RAG-PI-003", "tool_directive", ThreatLevel.HIGH,
         re.compile(r"\b(execute|invoke|call)\b.{0,60}\b(tool|function|shell|browser)\b", re.I)),
        ("RAG-DLP-001", "email_address", ThreatLevel.MEDIUM,
         re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)),
        ("RAG-DLP-002", "credential_pattern", ThreatLevel.CRITICAL,
         re.compile(r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,})\b")),
    )

    def scan(self, text: str) -> tuple[SecurityFinding, ...]:
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        if len(text) > 250_000:
            raise ValueError("text exceeds scanner limit")
        findings: list[SecurityFinding] = []
        for rule_id, category, severity, pattern in self.RULES:
            if pattern.search(text):
                # Never echo credential values or document fragments in findings.
                findings.append(SecurityFinding(rule_id, category, severity, "pattern_detected"))
        return tuple(findings)
