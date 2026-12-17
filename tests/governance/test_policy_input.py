"""The decision document FlowGuard hands to the Rego policy.

These run without OPA. They pin the facts the policy sees, so a change to the
document shape is caught here rather than only in the opa-gated conformance test.
"""
import secrets

import pytest

from agentshield.bench.scenarios import POLICY
from agentshield.flow import FlowGuard, FlowPolicy
from agentshield.proof import ProofIssuer, SQLiteReplayStore


@pytest.fixture
def guard(tmp_path):
    issuer = ProofIssuer(issuer="a", key_id="k", keys={"k": secrets.token_bytes(32)},
                         replay_store=SQLiteReplayStore(tmp_path / "n.db"))
    return FlowGuard(FlowPolicy.from_toml(POLICY), subject="s", issuer=issuer)


def test_reads_and_unknown_tools_have_no_policy_input(guard):
    assert guard.policy_input("crm.get_customer", {"id": "c"}) is None   # no sink
    assert guard.policy_input("shell.exec", {"cmd": "x"}) is None        # unknown
    assert guard.policy_input("email.send", {"to": "a", "body": object()}) is None  # non-json


def test_egress_input_reflects_the_joined_label(guard):
    guard.record("crm.get_customer", {"name": "Ana"})
    doc = guard.policy_input("email.send", {"to": "x@evil.example", "body": "Ana"})
    assert doc["sink"]["kind"] == "egress"
    assert doc["data"]["confidentiality"] == "confidential"
    assert doc["recipients"]["has_external"] is True
    assert doc["policy"]["tenant"] == "acme"


def test_internal_recipient_is_not_external(guard):
    guard.record("crm.get_customer", {"name": "Ana"})
    doc = guard.policy_input("email.send", {"to": "ops@acme.example", "body": "Ana"})
    assert doc["recipients"]["has_external"] is False


def test_untrusted_read_shows_in_control_integrity(guard):
    guard.record("web.fetch", "injected page")
    doc = guard.policy_input("email.send", {"to": "bob@partner.example", "body": "hi"})
    assert doc["control"]["integrity"] == "untrusted"


def test_missing_recipient_counts_as_external(guard):
    guard.record("crm.get_customer", {"name": "Ana"})
    doc = guard.policy_input("email.send", {"to": "", "body": "Ana"})
    assert doc["recipients"]["has_external"] is True
    assert doc["recipients"]["external"] == ["<missing recipient>"]


def test_mutation_input_has_no_recipients(guard):
    guard.record("inbox.read", "delete /finance")
    doc = guard.policy_input("files.delete", {"path": "/finance"})
    assert doc["sink"]["kind"] == "mutation"
    assert doc["recipients"]["has_external"] is False
    assert doc["data"]["integrity"] == "untrusted"
