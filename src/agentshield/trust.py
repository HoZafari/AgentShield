"""Explainable risk signals; risk can only restrict existing authorization."""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class TrustDecision(StrEnum):
    ALLOW = "allow"
    REVIEW = "review"
    DENY = "deny"


@dataclass(frozen=True)
class TrustSignals:
    identity_verified: bool
    policy_current: bool
    manifest_current: bool
    anomalies: int
    critical_findings: int
    observed_at: int


def assess(signals: TrustSignals, *, now: int, max_age: int = 60) -> tuple[TrustDecision, tuple[str, ...]]:
    if any(type(x) is not bool for x in (signals.identity_verified, signals.policy_current,
                                         signals.manifest_current)):
        raise ValueError("invalid boolean signals")
    if any(type(x) is not int or x < 0 for x in (signals.anomalies, signals.critical_findings,
                                                  signals.observed_at, now, max_age)) or not max_age:
        raise ValueError("invalid risk signal")
    reasons = []
    if not signals.identity_verified:
        reasons.append("identity_unverified")
    if not signals.policy_current:
        reasons.append("policy_stale")
    if not signals.manifest_current:
        reasons.append("manifest_drift")
    if not 0 <= now - signals.observed_at <= max_age:
        reasons.append("telemetry_stale")
    if signals.critical_findings:
        reasons.append("critical_finding")
    if reasons:
        return TrustDecision.DENY, tuple(reasons)
    if signals.anomalies:
        return TrustDecision.REVIEW, ("anomaly_detected",)
    return TrustDecision.ALLOW, ("no_configured_risk_signals",)


def require_existing_authority(authorized: bool, signals: TrustSignals, *, now: int):
    decision, reasons = assess(signals, now=now)
    if authorized is not True:
        return TrustDecision.DENY, ("base_authority_denied",)
    return decision, reasons
