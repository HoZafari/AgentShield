"""Proof-bound SOC response dispatch; never registers live actions by default."""
from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any

from agentshield.integrations.soc.proof_gate import ProofVerifier, authorize_response_action


class ResponseExecutor:
    def __init__(self, verifier: ProofVerifier,
                 handlers: Mapping[str, Callable[[str, str, str, bytes], Any]]):
        self._verifier = verifier
        self._handlers = MappingProxyType(dict(handlers))

    def execute(self, token: str, *, subject: str, tenant: str, audience: str,
                incident_id: str, action: str, target: str,
                parameters: Mapping[str, Any], policy_version: str,
                approval_id: str, approval_digest: str) -> Any:
        handler = self._handlers.get(action)
        if handler is None:
            raise PermissionError("response action not configured")
        if not all(type(v) is str and v and v.strip() == v for v in
                   (subject, tenant, audience, incident_id, action, target, policy_version,
                    approval_id, approval_digest)):
            raise ValueError("invalid response context")
        # Snapshot mutable model output before verifying; dispatch only this snapshot.
        raw = json.dumps(dict(parameters), sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
        if len(raw) > 1_000_000:
            raise ValueError("response parameters too large")
        grant = authorize_response_action(
            self._verifier, token, subject=subject, tenant=tenant, audience=audience,
            incident_id=incident_id, action=action, target=target,
            parameters=json.loads(raw), policy_version=policy_version,
            approval_id=approval_id, approval_digest=approval_digest,
        )
        if grant is None or grant is False:
            raise PermissionError("verifier did not grant authority")
        return handler(tenant, incident_id, target, raw)
