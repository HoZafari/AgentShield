from __future__ import annotations

from fastapi import Depends, FastAPI, Header, HTTPException, status

from agentshield.config import build_demo_service
from agentshield.identity import AgentIdentity
from agentshield.models import AuthorizationRequest, AuthorizationResponse, ApprovalDecision

app = FastAPI(
    title="AgentShield",
    version="0.1.0",
    description="Identity-aware authorization and audit reference service for AI agents.",
)

_service = None
_registry = None


def get_components():
    global _service, _registry
    if _service is None or _registry is None:
        try:
            _service, _registry, _ = build_demo_service()
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
    return _service, _registry


def authenticated_agent(authorization: str | None = Header(default=None)) -> AgentIdentity:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Bearer credential required")
    _, registry = get_components()
    identity = registry.authenticate(authorization.removeprefix("Bearer ").strip())
    if identity is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent credential")
    return identity


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "agentshield", "version": "0.1.0"}


@app.post("/v1/authorize", response_model=AuthorizationResponse)
def authorize(request: AuthorizationRequest, identity: AgentIdentity = Depends(authenticated_agent)):
    service, _ = get_components()
    return service.authorize(identity, request)


@app.post("/v1/approvals/{approval_id}/decision")
def approval_decision(
    approval_id: str,
    decision: ApprovalDecision,
    identity: AgentIdentity = Depends(authenticated_agent),
):
    service, _ = get_components()
    pending = service.pending.get(approval_id)
    if pending is None:
        raise HTTPException(status_code=404, detail="Approval not found")
    if identity.agent_id != "demo-agent":
        raise HTTPException(status_code=403, detail="Not authorised to review this request")
    result = service.decide_approval(approval_id, decision)
    if result is None:
        raise HTTPException(status_code=409, detail="Approval is no longer pending")
    return result


@app.get("/v1/audit/verify")
def verify_audit(identity: AgentIdentity = Depends(authenticated_agent)):
    service, _ = get_components()
    if "support" not in identity.roles:
        raise HTTPException(status_code=403, detail="Insufficient role")
    return service.audit_log.verify()