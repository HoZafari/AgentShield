"""Authenticated approvals: a human approves a call, and we verify who they are.

The broker ties three things together:

1. A flow decision that needs approval goes out to a channel (Slack/Teams).
2. A human approves it. Their OIDC token is verified (Okta, Entra ID, ...), so
   the approval is tied to a real, named identity, not an unauthenticated click.
3. Only then is the FlowGuard action proof minted for that exact call.

Two rules the broker enforces on top of verification:

* **Authorization.** The approver's identity (an email or group claim) must be in
  the configured set of approvers.
* **Separation of duty.** The approver must not be the agent's own identity, so a
  compromised agent cannot approve itself even with a valid token.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from agentshield.approvals.notify import ApprovalRequest, Notifier
from agentshield.authn.oidc import IdentityError, OidcVerifier
from agentshield.flow.guard import Decision, FlowGuard


class ApprovalDenied(PermissionError):
    """The approver was not authorized, or verification failed."""


@dataclass
class ApprovalBroker:
    guard: FlowGuard
    notifier: Notifier
    verifier: OidcVerifier
    authorized_approvers: frozenset[str]
    approver_claim: str = "email"
    ttl_seconds: int = 120
    _pending: dict[str, str] = field(default_factory=dict, init=False)  # approval_id -> input_digest

    def request(self, decision: Decision, *, approval_id: str) -> ApprovalRequest:
        """Send a pending decision out for approval, and remember it by id."""
        req = ApprovalRequest.from_decision(
            decision, approval_id=approval_id, subject=self.guard.subject,
            tenant=self.guard.policy.tenant)
        self._pending[approval_id] = decision.input_digest
        self.notifier.send(req)
        return req

    def approve(self, decision: Decision, *, approver_token: str, approval_id: str) -> str:
        """Verify the approver, enforce the two rules, and mint the proof.

        Raises :class:`ApprovalDenied` on any failure. On success returns a proof
        to pass to ``FlowGuard.call(..., proof=..., approval_id=...)``.
        """
        if self._pending.get(approval_id) != decision.input_digest:
            raise ApprovalDenied("no pending approval matches this decision and id")
        try:
            claims = self.verifier.verify(approver_token)
        except IdentityError as exc:
            raise ApprovalDenied(f"approver identity rejected: {exc}") from exc

        approver = claims.get(self.approver_claim)
        if not isinstance(approver, str) or not approver:
            raise ApprovalDenied(f"token has no {self.approver_claim!r} claim")
        if approver not in self.authorized_approvers:
            raise ApprovalDenied(f"{approver} is not an authorized approver")
        if approver == self.guard.subject:
            raise ApprovalDenied("separation of duty: an agent cannot approve its own call")

        proof = self.guard.approve(decision, approval_id=approval_id, ttl_seconds=self.ttl_seconds)
        del self._pending[approval_id]
        return proof
