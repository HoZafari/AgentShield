from __future__ import annotations

import os
from pathlib import Path

from agentshield.audit import HashChainAuditLog
from agentshield.identity import IdentityRegistry
from agentshield.models import RiskLevel
from agentshield.policy import AgentPolicy, PolicyEngine
from agentshield.service import AuthorizationService


def build_demo_service() -> tuple[AuthorizationService, IdentityRegistry]:
    registry = IdentityRegistry()
    agent_key = os.getenv("AGENTSHIELD_DEMO_KEY")
    reviewer_key = os.getenv("AGENTSHIELD_REVIEWER_KEY")
    if not agent_key or not reviewer_key:
        raise RuntimeError(
            "Set AGENTSHIELD_DEMO_KEY and AGENTSHIELD_REVIEWER_KEY. "
            "Generate separate keys with scripts/provision_demo.py."
        )
    if agent_key == reviewer_key:
        raise RuntimeError("Agent and reviewer credentials must be different.")
    registry.register("demo-agent", {"support"}, api_key=agent_key)
    registry.register("demo-reviewer", {"approval_reviewer"}, api_key=reviewer_key)

    policies = {
        "demo-agent": AgentPolicy(
            allowed_tools=frozenset({"ticketing", "knowledge_base"}),
            allowed_actions=frozenset({"read", "comment"}),
            required_roles=frozenset({"support"}),
            risk_by_operation={
                "ticketing:read": RiskLevel.LOW,
                "knowledge_base:read": RiskLevel.LOW,
                "ticketing:comment": RiskLevel.HIGH,
            },
        )
    }
    log_path = os.getenv("AGENTSHIELD_AUDIT_PATH", "./var/audit.jsonl")
    service = AuthorizationService(PolicyEngine(policies), HashChainAuditLog(Path(log_path)))
    return service, registry
