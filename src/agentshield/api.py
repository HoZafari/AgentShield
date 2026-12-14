from __future__ import annotations

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import HTMLResponse

from agentshield.config import build_demo_service
from agentshield.identity import AgentIdentity
from agentshield.models import ApprovalDecision, AuthorizationRequest, AuthorizationResponse

app = FastAPI(
    title="AgentShield",
    version="0.3.0",
    description="Identity-aware authorisation and audit reference service for AI agents.",
)

_service = None
_registry = None


def get_components():
    global _service, _registry
    if _service is None or _registry is None:
        try:
            _service, _registry = build_demo_service()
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
    return {"status": "ok", "service": "agentshield", "version": "0.3.0"}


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
    try:
        result = service.decide_approval(approval_id, identity, decision)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    if result is None:
        raise HTTPException(status_code=404, detail="Approval not found or no longer pending")
    return result


@app.get("/v1/audit/verify")
def verify_audit(identity: AgentIdentity = Depends(authenticated_agent)):
    service, _ = get_components()
    if "support" not in identity.roles and "approval_reviewer" not in identity.roles:
        raise HTTPException(status_code=403, detail="Insufficient role")
    return service.audit_log.verify()


@app.get("/v1/monitor", response_class=HTMLResponse)
def monitor(identity: AgentIdentity = Depends(authenticated_agent)):
    if "approval_reviewer" not in identity.roles:
        raise HTTPException(status_code=403, detail="Reviewer role required")
    service, _ = get_components()
    audit = service.audit_log.verify()
    from html import escape
    count = escape(str(audit.get("events", 0)))
    integrity = "valid" if audit.get("valid") is True else "invalid"
    return HTMLResponse(
        '<!doctype html><html lang="en"><meta charset="utf-8"><title>AgentShield monitor</title>'
        '<h1>AgentShield local monitor</h1><p>Audit integrity: ' + integrity +
        '</p><p>Verified event count: ' + count + '</p>'
        '<p>Authenticated single-instance snapshot; refresh for current state.</p></html>',
        headers={"Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
                 "X-Content-Type-Options": "nosniff"},
    )
