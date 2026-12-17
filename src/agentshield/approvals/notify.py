"""Approval requests, and how they reach a human (Slack or Teams).

When a flow decision needs approval, a human has to see the exact call and act on
it. This module turns a decision into an :class:`ApprovalRequest` and renders it
as a Slack Block Kit message or a Microsoft Teams Adaptive Card. A notifier
delivers it; the webhook notifier posts to an incoming-webhook URL, and the
recording notifier keeps requests in memory for tests.
"""
from __future__ import annotations

import json
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from agentshield.flow.guard import Decision, Verdict


@dataclass(frozen=True)
class ApprovalRequest:
    approval_id: str
    tool: str
    reasons: tuple[str, ...]
    subject: str
    tenant: str
    input_digest: str
    approval_digest: str

    @classmethod
    def from_decision(cls, decision: Decision, *, approval_id: str, subject: str,
                      tenant: str) -> ApprovalRequest:
        if decision.verdict is not Verdict.REQUIRE_APPROVAL or decision.approval_digest is None:
            raise ValueError("only a require_approval decision can be sent for approval")
        return cls(approval_id, decision.tool, decision.reasons, subject, tenant,
                   decision.input_digest, decision.approval_digest)

    def summary(self) -> str:
        why = "; ".join(self.reasons) if self.reasons else "policy requires approval"
        return f"Agent {self.subject} wants to call {self.tool} ({self.tenant}). {why}"


def slack_blocks(request: ApprovalRequest) -> dict[str, Any]:
    """A Slack Block Kit message. Pair the buttons with your own interaction handler."""
    fields = [
        f"*Tool:*\n`{request.tool}`", f"*Tenant:*\n{request.tenant}",
        f"*Agent:*\n{request.subject}", f"*Approval id:*\n`{request.approval_id}`",
    ]
    return {
        "text": f"Approval needed: {request.tool}",
        "blocks": [
            {"type": "header", "content": {"type": "plain_text", "text": "AgentShield approval"}},
            {"type": "section", "fields": [{"type": "mrkdwn", "text": f} for f in fields]},
            {"type": "section", "content": {"type": "mrkdwn",
                "text": "*Why:* " + ("; ".join(request.reasons) or "policy requires approval")}},
            {"type": "context", "elements": [{"type": "mrkdwn",
                "text": f"input sha256 `{request.input_digest[:16]}…`"}]},
            {"type": "actions", "elements": [
                {"type": "button", "style": "primary",
                 "text": {"type": "plain_text", "text": "Approve"},
                 "value": request.approval_id, "action_id": "agentshield_approve"},
                {"type": "button", "style": "danger",
                 "text": {"type": "plain_text", "text": "Deny"},
                 "value": request.approval_id, "action_id": "agentshield_deny"},
            ]},
        ],
    }


def teams_card(request: ApprovalRequest) -> dict[str, Any]:
    """A Microsoft Teams Adaptive Card, wrapped for an incoming webhook."""
    facts = [
        {"title": "Tool", "value": request.tool}, {"title": "Tenant", "value": request.tenant},
        {"title": "Agent", "value": request.subject},
        {"title": "Approval id", "value": request.approval_id},
        {"title": "Why", "value": "; ".join(request.reasons) or "policy requires approval"},
    ]
    card = {
        "type": "AdaptiveCard", "version": "1.4",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "body": [
            {"type": "TextBlock", "size": "Medium", "weight": "Bolder",
             "text": "AgentShield approval"},
            {"type": "FactSet", "facts": facts},
            {"type": "TextBlock", "isSubtle": True, "wrap": True,
             "text": f"input sha256 {request.input_digest[:16]}…"},
        ],
        "actions": [
            {"type": "Action.Submit", "title": "Approve",
             "data": {"decision": "approve", "approval_id": request.approval_id}},
            {"type": "Action.Submit", "title": "Deny",
             "data": {"decision": "deny", "approval_id": request.approval_id}},
        ],
    }
    return {"type": "message", "attachments": [
        {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}


class Notifier(Protocol):
    def send(self, request: ApprovalRequest) -> None: ...


class RecordingNotifier:
    """Keeps requests in memory instead of sending them. For tests and dry runs."""

    def __init__(self) -> None:
        self.sent: list[ApprovalRequest] = []

    def send(self, request: ApprovalRequest) -> None:
        self.sent.append(request)


class WebhookNotifier:
    """Post an approval request to a Slack or Teams incoming-webhook URL."""

    def __init__(self, url: str, *, platform: Literal["slack", "teams"] = "slack",
                 timeout: float = 10.0) -> None:
        if not url.startswith("https://"):
            raise ValueError("webhook url must be https")
        self.url = url
        self.platform = platform
        self.timeout = timeout

    def _payload(self, request: ApprovalRequest) -> dict[str, Any]:
        return slack_blocks(request) if self.platform == "slack" else teams_card(request)

    def send(self, request: ApprovalRequest) -> None:
        body = json.dumps(self._payload(request)).encode("utf-8")
        http = urllib.request.Request(
            self.url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(http, timeout=self.timeout) as resp:
            if resp.status >= 300:
                raise RuntimeError(f"webhook returned {resp.status}")


def fan_out(request: ApprovalRequest, notifiers: Sequence[Notifier]) -> None:
    for notifier in notifiers:
        notifier.send(request)
