from __future__ import annotations

from dataclasses import dataclass, field

from agentshield.identity import AgentIdentity
from agentshield.models import AuthorizationRequest, RiskLevel


@dataclass(frozen=True)
class AgentPolicy:
    allowed_tools: frozenset[str]
    allowed_actions: frozenset[str]
    required_roles: frozenset[str] = frozenset()
    # Risk is server-side policy, never trusted from an agent-supplied request.
    risk_by_operation: dict[str, RiskLevel] = field(default_factory=dict)


@dataclass(frozen=True)
class PolicyDecision:
    decision: str
    reason: str
    risk: RiskLevel
    requires_approval: bool = False


class PolicyEngine:
    """Deny-by-default deterministic policy evaluator."""

    def __init__(self, policies: dict[str, AgentPolicy]) -> None:
        self._policies = policies

    def evaluate(self, identity: AgentIdentity, request: AuthorizationRequest) -> PolicyDecision:
        policy = self._policies.get(identity.agent_id)
        if policy is None:
            return PolicyDecision("deny", "agent_has_no_policy", RiskLevel.CRITICAL)
        if request.tool not in policy.allowed_tools:
            return PolicyDecision("deny", "tool_not_allowlisted", RiskLevel.CRITICAL)
        if request.action not in policy.allowed_actions:
            return PolicyDecision("deny", "action_not_allowlisted", RiskLevel.CRITICAL)
        if not policy.required_roles.issubset(identity.roles):
            return PolicyDecision("deny", "required_role_missing", RiskLevel.CRITICAL)

        operation = f"{request.tool}:{request.action}"
        # Unclassified operations fail closed into the highest approval tier.
        risk = policy.risk_by_operation.get(operation, RiskLevel.CRITICAL)
        if risk in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
            return PolicyDecision("pending_approval", "high_risk_action_requires_human_approval", risk, True)
        return PolicyDecision("allow", "policy_permitted", risk)
