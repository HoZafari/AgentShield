from __future__ import annotations

import hashlib
import json
import os

from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from agentshield.rag.engine import RAGSecurityEngine
from agentshield.rag.models import Document, Principal

app = FastAPI(title="AgentShield RAG", version="0.5.0", description="Security control plane for RAG retrieval pipelines")
engine = RAGSecurityEngine()


class DocumentReferenceInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    document_id: str = Field(min_length=1, max_length=128)


class RetrievalInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    candidates: list[DocumentReferenceInput] = Field(max_length=100)


def _json_registry(name: str, label: str) -> dict:
    raw = os.environ.get(name, "")
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=503, detail=f"{label} configuration is invalid") from exc
    if not isinstance(value, dict):
        raise HTTPException(status_code=503, detail=f"{label} must be a JSON object")
    return value


def resolve_principal(authorization: str | None) -> Principal:
    """Resolve bearer credentials to server-side identity and role claims."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Bearer credential required")
    token = authorization[7:].strip()
    if not token or len(token) > 4096:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid bearer credential")
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    claims = _json_registry("RAGSHIELD_PRINCIPALS_JSON", "Principal registry").get(digest)
    if not isinstance(claims, dict):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid bearer credential")
    subject, tenant_id, roles = claims.get("subject"), claims.get("tenant_id"), claims.get("roles", [])
    if not isinstance(subject, str) or not subject or not isinstance(tenant_id, str) or not tenant_id:
        raise HTTPException(status_code=503, detail="Principal registry entry is malformed")
    if not isinstance(roles, list) or any(not isinstance(role, str) for role in roles):
        raise HTTPException(status_code=503, detail="Principal registry roles are malformed")
    return Principal(subject, tenant_id, frozenset(roles))


def resolve_document(document_id: str) -> Document:
    """Resolve all document security metadata from a server-controlled catalog.

    Client requests carry identifiers only. Tenant, owner, classification and
    content must be populated by the trusted ingestion/retrieval adapter.
    """
    record = _json_registry("RAGSHIELD_DOCUMENTS_JSON", "Document registry").get(document_id)
    if not isinstance(record, dict):
        raise HTTPException(status_code=404, detail="Document not found")
    tenant_id, owner, content = record.get("tenant_id"), record.get("owner"), record.get("text")
    classification = record.get("classification", "internal")
    if not all(isinstance(value, str) and value for value in (tenant_id, owner, content, classification)):
        raise HTTPException(status_code=503, detail="Document registry entry is malformed")
    if len(content) > 250_000:
        raise HTTPException(status_code=503, detail="Document registry entry exceeds the configured size limit")
    # The public evaluation API never upgrades provenance to trusted.
    return Document(document_id, tenant_id, owner, content, classification, trusted=False)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "agentshield.rag", "version": "0.5.0"}


@app.post("/v1/retrieval/evaluate")
def evaluate(payload: RetrievalInput, authorization: str | None = Header(default=None)) -> dict:
    principal = resolve_principal(authorization)
    documents = [resolve_document(item.document_id) for item in payload.candidates]
    decision = engine.evaluate_retrieval(principal, documents)
    return {
        "allowed": decision.allowed,
        "reason": decision.reason,
        "risk_score": decision.risk_score,
        "results": [result.__dict__ for result in decision.results],
        "findings": [finding.__dict__ for finding in decision.findings],
    }
