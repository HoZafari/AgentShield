"""Approval-bound proof gate for SentinelOps response actions."""
from __future__ import annotations
from typing import Any, Mapping, Protocol

from agentshield.proof import canonical_input_digest

class ProofVerifier(Protocol):
    def verify_and_consume(self, token: str, **context: Any) -> Any: ...


def authorize_response_action(verifier: ProofVerifier, token: str, *,
    subject: str, tenant: str, audience: str, incident_id: str, action: str,
    target: str, parameters: Mapping[str, Any], policy_version: str,
    approval_id: str, approval_digest: str) -> Any:
    """Verify exact incident/action/target/parameters before response execution."""
    if not incident_id or not action or not target or not tenant:
        raise ValueError("incident, action, target and tenant are required")
    payload = {"incident_id": incident_id, "action": action,
               "target": target, "parameters": dict(parameters)}
    return verifier.verify_and_consume(token, subject=subject, tenant=tenant,
        audience=audience, tool="agentshield.soc.response", action=action,
        resource=f"incident:{incident_id}:{target}",
        input_digest=canonical_input_digest(payload), policy_version=policy_version,
        approval_id=approval_id, approval_digest=approval_digest)
