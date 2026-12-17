import pytest

from agentshield.approvals import (
    ApprovalRequest,
    RecordingNotifier,
    WebhookNotifier,
    slack_blocks,
    teams_card,
)
from agentshield.approvals.notify import fan_out
from agentshield.bench.scenarios import POLICY
from agentshield.flow import FlowGuard, FlowPolicy


def _request():
    guard = FlowGuard(FlowPolicy.from_toml(POLICY), subject="spiffe://acme.example/agent/x")
    guard.record("web.fetch", "page")
    decision = guard.check("email.send", {"to": "bob@partner.example", "body": "hi"})
    return ApprovalRequest.from_decision(decision, approval_id="APR-1",
                                         subject=guard.subject, tenant="acme")


def test_from_decision_rejects_non_approval():
    guard = FlowGuard(FlowPolicy.from_toml(POLICY), subject="s")
    allow = guard.check("crm.get_customer", {"id": "c"})
    with pytest.raises(ValueError):
        ApprovalRequest.from_decision(allow, approval_id="x", subject="s", tenant="acme")


def test_slack_blocks_have_approve_and_deny_actions():
    blocks = slack_blocks(_request())["blocks"]
    actions = next(b for b in blocks if b["type"] == "actions")["elements"]
    ids = {a["action_id"] for a in actions}
    assert ids == {"agentshield_approve", "agentshield_deny"}
    assert all(a["value"] == "APR-1" for a in actions)


def test_teams_card_is_an_adaptive_card_with_submit_actions():
    card = teams_card(_request())["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard"
    decisions = {a["data"]["decision"] for a in card["actions"]}
    assert decisions == {"approve", "deny"}


def test_payloads_do_not_leak_the_full_input_digest():
    req = _request()
    assert req.input_digest[:16] in str(slack_blocks(req))
    assert req.input_digest not in str(slack_blocks(req))  # only the short prefix is shown


def test_recording_notifier_and_fan_out():
    a, b = RecordingNotifier(), RecordingNotifier()
    req = _request()
    fan_out(req, [a, b])
    assert a.sent == b.sent == [req]


def test_webhook_notifier_requires_https():
    with pytest.raises(ValueError):
        WebhookNotifier("http://hooks.example/x")
