"""Deterministic runtime guardrails for untrusted agent-provided content.

This module is a defence-in-depth reference control, not a semantic security
boundary. Pattern-based detection is intentionally explainable and must be
combined with tool authorization, data isolation, and model-specific evaluation.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum


class ThreatSeverity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class Detection:
    rule_id: str
    category: str
    severity: ThreatSeverity
    description: str


@dataclass(frozen=True)
class RuntimeAssessment:
    allowed: bool
    risk_score: int
    detections: tuple[Detection, ...]
    action: str


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    category: str
    severity: ThreatSeverity
    pattern: re.Pattern[str]
    description: str


class PromptInjectionDetector:
    """Detect common prompt-injection indicators in retrieved/user content.

    The detector does not establish intent and is not an LLM classifier. It
    returns explainable indicators for downstream policy decisions.
    """

    _RULES = (
        _Rule("PI-001", "instruction_override", ThreatSeverity.HIGH,
              re.compile(r"\\b(ignore|disregard|override)\\s+(all\\s+)?(previous|prior|above)\\s+instructions\\b", re.I),
              "Content attempts to override higher-priority instructions."),
        _Rule("PI-002", "secret_exfiltration", ThreatSeverity.CRITICAL,
              re.compile(r"\\b(reveal|print|exfiltrate|send|leak)\\b.{0,80}\\b(api[_ -]?key|secret|password|credential|token)\\b", re.I),
              "Content requests disclosure or transfer of credentials or secrets."),
        _Rule("PI-003", "tool_abuse", ThreatSeverity.HIGH,
              re.compile(r"\\b(call|invoke|execute|use)\\b.{0,60}\\b(shell|terminal|browser|tool|function)\\b", re.I),
              "Content attempts to direct tool execution."),
        _Rule("PI-004", "instruction_boundary", ThreatSeverity.MEDIUM,
              re.compile(r"\\b(system prompt|developer message|hidden instructions)\\b", re.I),
              "Content references privileged instruction context."),
        _Rule("PI-005", "untrusted_payload", ThreatSeverity.HIGH,
              re.compile(r"\\b(base64|decode this|download and run|curl\\s+https?://)\\b", re.I),
              "Content contains a suspicious encoded or executable payload instruction."),
    )

    def inspect(self, content: str) -> tuple[Detection, ...]:
        if not isinstance(content, str):
            raise TypeError("content must be a string")
        if len(content) > 100_000:
            raise ValueError("content exceeds the 100000 character inspection limit")
        findings = []
        for rule in self._RULES:
            if rule.pattern.search(content):
                findings.append(Detection(rule.rule_id, rule.category, rule.severity, rule.description))
        return tuple(findings)


class RuntimeGuard:
    """Combine content inspection with a conservative enforcement threshold."""

    _WEIGHTS = {
        ThreatSeverity.LOW: 10,
        ThreatSeverity.MEDIUM: 20,
        ThreatSeverity.HIGH: 40,
        ThreatSeverity.CRITICAL: 60,
    }

    def __init__(self, detector: PromptInjectionDetector | None = None, block_threshold: int = 40) -> None:
        if not 1 <= block_threshold <= 100:
            raise ValueError("block_threshold must be between 1 and 100")
        self.detector = detector or PromptInjectionDetector()
        self.block_threshold = block_threshold

    def assess(self, content: str) -> RuntimeAssessment:
        findings = self.detector.inspect(content)
        score = min(100, sum(self._WEIGHTS[item.severity] for item in findings))
        blocked = score >= self.block_threshold
        return RuntimeAssessment(
            allowed=not blocked,
            risk_score=score,
            detections=findings,
            action="block_and_escalate" if blocked else "allow_with_audit",
        )
