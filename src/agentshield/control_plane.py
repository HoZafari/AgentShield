"""Compose delegation and risk with proof enforcement before synthetic dispatch."""
from __future__ import annotations

import time

from agentshield.authority import AuthorityRegistry
from agentshield.execution import ProofExecutor
from agentshield.trust import TrustDecision, TrustSignals, assess


class ControlPlane:
    def __init__(self, registry: AuthorityRegistry, executor: ProofExecutor):
        self._registry = registry
        self._executor = executor

    def execute(self, token: str, *, grant_id: str, signals: TrustSignals, payload: bytes,
                subject: str, tenant: str, audience: str, tool: str, action: str,
                resource: str, policy_version: str, approval_id: str, approval_digest: str):
        # subject and signals must come from trusted authentication/telemetry adapters.
        self._registry.require(grant_id, authenticated_subject=subject, tenant=tenant,
                               tool=tool, action=action, resource=resource)
        decision, reasons = assess(signals, now=int(time.time()))
        if decision != TrustDecision.ALLOW:
            raise PermissionError("risk gate: " + ",".join(reasons))
        return self._executor.execute(token, payload=payload, subject=subject, tenant=tenant,
                                      audience=audience, tool=tool, action=action, resource=resource,
                                      policy_version=policy_version, approval_id=approval_id,
                                      approval_digest=approval_digest)
