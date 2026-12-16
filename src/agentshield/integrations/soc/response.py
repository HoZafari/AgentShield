from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ResponseRequest:
    incident_id: str
    action: str
    target: str
    requested_by: str
    rationale: str


@dataclass(frozen=True)
class ResponseDecision:
    permitted: bool
    state: str
    reason: str


class ResponseGate:
    """Fail-closed response policy gate; does not execute containment actions.

    approved_by is an identity assertion supplied by the integration. A
    production executor must authenticate the reviewer and verify a durable,
    action-bound approval record before execution.
    """

    DESTRUCTIVE = frozenset({
        "disable_account", "isolate_endpoint", "revoke_credentials", "delete_resource"
    })
    NON_DESTRUCTIVE = frozenset({
        "collect_process_tree", "capture_memory_snapshot", "create_ticket", "notify_owner"
    })
    SUPPORTED_ACTIONS = DESTRUCTIVE | NON_DESTRUCTIVE

    def evaluate(self, request: ResponseRequest, *, approved_by: str | None = None) -> ResponseDecision:
        if not all(isinstance(value, str) and value.strip() for value in (
            request.incident_id, request.action, request.target, request.requested_by, request.rationale
        )):
            return ResponseDecision(False, "denied", "Required response fields must be non-empty strings.")
        if request.requested_by != request.requested_by.strip():
            return ResponseDecision(False, "denied", "Requester identity must be canonical.")
        if request.action not in self.SUPPORTED_ACTIONS:
            return ResponseDecision(False, "denied", "Unknown response action is denied by default.")
        if request.action in self.DESTRUCTIVE:
            if approved_by is None:
                return ResponseDecision(False, "pending_approval", "Destructive response requires human approval.")
            if not isinstance(approved_by, str) or not approved_by or approved_by.strip() != approved_by:
                return ResponseDecision(False, "denied", "Reviewer identity must be canonical.")
            if approved_by.strip() == request.requested_by:
                return ResponseDecision(False, "denied", "Requester cannot approve their own response.")
        return ResponseDecision(True, "authorised_for_execution", "Known response action passed the policy gate.")
