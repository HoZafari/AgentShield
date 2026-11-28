from __future__ import annotations

import uuid
from dataclasses import dataclass

from agentshield.audit import HashChainAuditLog
from agentshield.identity import AgentIdentity
from agentshield.models import AuthorizationRequest, ApprovalDecision
from agentshield.policy import PolicyEngine


@dataclass
class PendingApproval:
    approval_id: str
    agent_id: str
    request: AuthorizationRequest
    status: str = "pending"


class AuthorizationService:
    def __init__(self, policy_engine: PolicyEngine, audit_log: HashChainAuditLog) -> None:
        self.policy_engine = policy_engine
        self.audit_log = audit_log
        self.pending: dict[str, PendingApproval] = {}

    def authorize(self, identity: AgentIdentity, request: AuthorizationRequest) -> dict:
        result = self.policy_engine.evaluate(identity, request)
        approval_id = None
        if result.requires_approval:
            approval_id = str(uuid.uuid4())
            self.pending[approval_id] = PendingApproval(approval_id, identity.agent_id, request)
        event_id = self.audit_log.append("authorization_decision", {
            "agent_id": identity.agent_id,
            "tool": request.tool,
            "action": request.action,
            "resource": request.resource,
            "risk": request.risk.value,
            "decision": result.decision,
            "reason": result.reason,
            "approval_id": approval_id,
        })
        return {
            "decision": result.decision,
            "reason": result.reason,
            "agent_id": identity.agent_id,
            "approval_id": approval_id,
            "audit_event_id": event_id,
        }

    def decide_approval(self, approval_id: str, decision: ApprovalDecision) -> dict | None:
        pending = self.pending.get(approval_id)
        if pending is None or pending.status != "pending":
            return None
        pending.status = "approved" if decision.approved else "rejected"
        event_id = self.audit_log.append("approval_decision", {
            "approval_id": approval_id,
            "agent_id": pending.agent_id,
            "approved": decision.approved,
            "reviewer": decision.reviewer,
            "rationale": decision.rationale,
        })
        return {"approval_id": approval_id, "status": pending.status, "audit_event_id": event_id}