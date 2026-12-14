"""Explicit execution boundary for proof-authorized operations."""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any

from agentshield.proof import ActionGrant, ProofIssuer


class ProofExecutor:
    """Verify immediately before dispatch; trusted handlers enforce resource ACLs.

    A consumed proof is not retried automatically, even if a handler fails.
    Handler registration and the expected context are trusted integration inputs.
    """
    def __init__(self, verifier: ProofIssuer,
                 handlers: Mapping[tuple[str, str], Callable[[ActionGrant, bytes], Any]]):
        self._verifier = verifier
        self._handlers = MappingProxyType(dict(handlers))

    def execute(self, token: str, *, payload: bytes, subject: str, tenant: str,
                audience: str, tool: str, action: str, resource: str,
                policy_version: str, approval_id: str, approval_digest: str) -> Any:
        if type(payload) is not bytes or len(payload) > 1_000_000:
            raise ValueError("immutable payload of at most 1 MB required")
        handler = self._handlers.get((tool, action))
        if handler is None:
            raise PermissionError("operation is not registered")
        grant = self._verifier.verify_and_consume(
            token, subject=subject, tenant=tenant, audience=audience,
            tool=tool, action=action, resource=resource,
            input_digest=hashlib.sha256(payload).hexdigest(),
            policy_version=policy_version, approval_id=approval_id,
            approval_digest=approval_digest,
        )
        return handler(grant, payload)
