"""Proof-gate adapter for sensitive RAG operations.

The verifier is injected to keep this service independent from the AgentShield
issuer implementation. The executor must hash the exact canonical payload it
will execute and verify at the final retrieval/export boundary.
"""
from __future__ import annotations
from typing import Any, Mapping, Protocol

from agentshield.proof import canonical_input_digest

class ProofVerifier(Protocol):
    def verify_and_consume(self, token: str, **context: Any) -> Any: ...


def authorize_rag_operation(verifier: ProofVerifier, token: str, *,
    subject: str, tenant: str, audience: str, operation: str, collection: str,
    document_ids: list[str], query: str, policy_version: str,
    approval_id: str, approval_digest: str) -> Any:
    """Verify one exact tenant-scoped retrieval/export/delete operation."""
    if not document_ids or any(not isinstance(item, str) or not item for item in document_ids):
        raise ValueError("document_ids must contain non-empty document identifiers")
    if operation not in {"retrieve", "export", "delete"}:
        raise ValueError("unsupported RAG operation")
    if not collection or not tenant:
        raise ValueError("tenant and collection are required")
    payload = {"operation": operation, "tenant": tenant, "collection": collection,
               "document_ids": list(document_ids), "query": query}
    return verifier.verify_and_consume(token, subject=subject, tenant=tenant,
        audience=audience, tool="agentshield.rag.documents", action=operation,
        resource=f"rag://{tenant}/{collection}",
        input_digest=canonical_input_digest(payload), policy_version=policy_version,
        approval_id=approval_id, approval_digest=approval_digest)
