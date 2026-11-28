from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass

from agentshield.audit import HashChainAuditLog
from agentshield.identity import AgentIdentity
from agentshield.models import ApprovalDecision, AuthorizationRequest
from agentshield.policy import PolicyEngine


@dataclass
class PendingApproval:
    approval_id: str
    agent_id: str
    request: AuthorizationRequest
    status: str = "pending"


class AuthorizationService:
    """In-process authorization/approval reference service.

    Audit append happens before in-memory state mutation so a failed audit write
    cannot leave an unaudited approval or decision behind. The lock protects
    this process only; use a transactional database and distributed locking
    before running multiple workers or replicas.
    """

    def __init__(self, policy_engine: PolicyEngine, audit_log: HashChainAuditLog) -> None:
        self.policy_engine = policy_engine
        self.audit_log = audit_log
        self.pending: dict[str, PendingApproval] = {}
        self._approval_lock = threading.Lock()

    def authorize(self, identity: AgentIdentity, request: AuthorizationRequest) -> dict:
        result = self.policy_engine.evaluate(identity, request)
        approval_id = str(uuid.uuid4()) if result.requires_approval else None
        event_id = self.audit_log.append("authorization_decision", {
            "agent_id": identity.agent_id,
            "tool": request.tool,
            "action": request.action,
            "resource": request.resource,
            "risk": result.risk.value,
            "decision": result.decision,
            "reason": result.reason,
            "approval_id": approval_id,
        })
        if approval_id is not None:
            with self._approval_lock:
                self.pending[approval_id] = PendingApproval(approval_id, identity.agent_id, request)
        return {
            "decision": result.decision,
            "reason": result.reason,
            "risk": result.risk.value,
            "agent_id": identity.agent_id,
            "approval_id": approval_id,
            "audit_event_id": event_id,
        }

    def decide_approval(
        self, approval_id: str, reviewer: AgentIdentity, decision: ApprovalDecision
    ) -> dict | None:
        if "approval_reviewer" not in reviewer.roles:
            raise PermissionError("A distinct approval_reviewer identity is required.")
        with self._approval_lock:
            pending = self.pending.get(approval_id)
            if pending is None or pending.status != "pending":
                return None
            if reviewer.agent_id == pending.agent_id:
                raise PermissionError("The requesting agent cannot approve its own request.")
            event_id = self.audit_log.append("approval_decision", {
                "approval_id": approval_id,
                "agent_id": pending.agent_id,
                "approved": decision.approved,
                "reviewer_id": reviewer.agent_id,
                "rationale": decision.rationale,
            })
            pending.status = "approved" if decision.approved else "rejected"
            return {
                "approval_id": approval_id,
                "status": pending.status,
                "reviewer_id": reviewer.agent_id,
                "audit_event_id": event_id,
            }
