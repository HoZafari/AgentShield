from __future__ import annotations

from dataclasses import dataclass
from agentshield.models import AuthorizationRequest, RiskLevel
from agentshield.identity import AgentIdentity


@dataclass(frozen=True)
class AgentPolicy:
    allowed_tools: frozenset[str]
    allowed_actions: frozenset[str]
    required_roles: frozenset[str] = frozenset()


@dataclass(frozen=True)
class PolicyDecision:
    decision: str
    reason: str
    requires_approval: bool = False


class PolicyEngine:
    """Deny-by-default deterministic policy evaluator."""

    def __init__(self, policies: dict[str, AgentPolicy]) -> None:
        self._policies = policies

    def evaluate(self, identity: AgentIdentity, request: AuthorizationRequest) -> PolicyDecision:
        policy = self._policies.get(identity.agent_id)
        if policy is None:
            return PolicyDecision("deny", "agent_has_no_policy")
        if request.tool not in policy.allowed_tools:
            return PolicyDecision("deny", "tool_not_allowlisted")
        if request.action not in policy.allowed_actions:
            return PolicyDecision("deny", "action_not_allowlisted")
        if not policy.required_roles.issubset(identity.roles):
            return PolicyDecision("deny", "required_role_missing")
        if request.risk in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
            return PolicyDecision("pending_approval", "high_risk_action_requires_human_approval", True)
        return PolicyDecision("allow", "policy_permitted")