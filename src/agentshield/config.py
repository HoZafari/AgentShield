from __future__ import annotations

import os
from pathlib import Path

from agentshield.audit import HashChainAuditLog
from agentshield.identity import IdentityRegistry
from agentshield.policy import AgentPolicy, PolicyEngine
from agentshield.service import AuthorizationService


def build_demo_service() -> tuple[AuthorizationService, IdentityRegistry, str]:
    registry = IdentityRegistry()
    api_key = os.getenv("AGENTSHIELD_DEMO_KEY")
    if not api_key:
        raise RuntimeError("Set AGENTSHIELD_DEMO_KEY. Generate one with scripts/provision_demo.py.")
    registry.register("demo-agent", {"support"}, api_key=api_key)
    policies = {
        "demo-agent": AgentPolicy(
            allowed_tools=frozenset({"ticketing", "knowledge_base"}),
            allowed_actions=frozenset({"read", "comment"}),
            required_roles=frozenset({"support"}),
        )
    }
    log_path = os.getenv("AGENTSHIELD_AUDIT_PATH", "./var/audit.jsonl")
    service = AuthorizationService(PolicyEngine(policies), HashChainAuditLog(Path(log_path)))
    return service, registry, api_key