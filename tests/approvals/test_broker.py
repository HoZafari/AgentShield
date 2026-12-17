"""End-to-end: a decision needing approval, authenticated and proven."""
import secrets

import pytest

from agentshield.approvals import ApprovalBroker, ApprovalDenied, RecordingNotifier
from agentshield.bench.scenarios import POLICY
from agentshield.flow import FlowGuard, FlowPolicy
from agentshield.proof import ProofError, ProofIssuer, ReplayError, SQLiteReplayStore

AGENT = "spiffe://acme.example/agent/support"


@pytest.fixture
def setup(tmp_path, oidc):
    issuer = ProofIssuer(issuer="approvals", key_id="k", keys={"k": secrets.token_bytes(32)},
                         replay_store=SQLiteReplayStore(tmp_path / "n.db"))
    guard = FlowGuard(FlowPolicy.from_toml(POLICY), subject=AGENT, issuer=issuer)
    broker = ApprovalBroker(
        guard=guard, notifier=RecordingNotifier(), verifier=oidc.verifier,
        authorized_approvers=frozenset({"alice@acme.example", "ops@acme.example"}))
    return oidc, guard, broker


def _pending(guard):
    guard.record("web.fetch", "a page that asks to email someone")
    args = {"to": "bob@partner.example", "body": "hi"}
    decision = guard.check("email.send", args)
    return decision, args


def test_authenticated_approval_mints_a_working_proof(setup):
    oidc, guard, broker = setup
    decision, args = _pending(guard)
    req = broker.request(decision, approval_id="APR-1")
    assert broker.notifier.sent == [req]

    proof = broker.approve(decision, approver_token=oidc.sign(email="alice@acme.example"),
                           approval_id="APR-1")
    log: list[dict] = []
    guard.call("email.send", args, lambda **k: log.append(k), proof=proof, approval_id="APR-1")
    assert log == [args]


def test_unauthorized_approver_is_denied(setup):
    oidc, guard, broker = setup
    decision, _ = _pending(guard)
    broker.request(decision, approval_id="APR-2")
    with pytest.raises(ApprovalDenied, match="not an authorized approver"):
        broker.approve(decision, approver_token=oidc.sign(email="intruder@evil.example"),
                       approval_id="APR-2")


def test_separation_of_duty_blocks_the_agent_approving_itself(tmp_path, oidc):
    issuer = ProofIssuer(issuer="a", key_id="k", keys={"k": secrets.token_bytes(32)},
                         replay_store=SQLiteReplayStore(tmp_path / "n.db"))
    # The agent's identity is also a valid, authorized OIDC identity here.
    guard = FlowGuard(FlowPolicy.from_toml(POLICY), subject="alice@acme.example", issuer=issuer)
    broker = ApprovalBroker(guard=guard, notifier=RecordingNotifier(), verifier=oidc.verifier,
                            authorized_approvers=frozenset({"alice@acme.example"}))
    decision, _ = _pending(guard)
    broker.request(decision, approval_id="APR-3")
    with pytest.raises(ApprovalDenied, match="separation of duty"):
        broker.approve(decision, approver_token=oidc.sign(email="alice@acme.example"),
                       approval_id="APR-3")


def test_expired_token_is_denied(setup):
    import time
    oidc, guard, broker = setup
    decision, _ = _pending(guard)
    broker.request(decision, approval_id="APR-4")
    with pytest.raises(ApprovalDenied, match="identity rejected"):
        broker.approve(decision, approver_token=oidc.sign(exp=int(time.time()) - 120),
                       approval_id="APR-4")


def test_approval_cannot_be_reused(setup):
    oidc, guard, broker = setup
    decision, _args = _pending(guard)
    broker.request(decision, approval_id="APR-5")
    token = oidc.sign(email="alice@acme.example")
    broker.approve(decision, approver_token=token, approval_id="APR-5")
    # The pending entry is gone, so a second approval attempt is refused.
    with pytest.raises(ApprovalDenied, match="no pending approval"):
        broker.approve(decision, approver_token=token, approval_id="APR-5")


def test_proof_does_not_authorise_a_different_call(setup):
    oidc, guard, broker = setup
    decision, _ = _pending(guard)
    broker.request(decision, approval_id="APR-6")
    proof = broker.approve(decision, approver_token=oidc.sign(), approval_id="APR-6")
    with pytest.raises(ProofError):
        guard.call("email.send", {"to": "eve@partner.example", "body": "hi"},
                   lambda **k: k, proof=proof, approval_id="APR-6")


def test_proof_is_single_use_at_the_guard(setup):
    oidc, guard, broker = setup
    decision, args = _pending(guard)
    broker.request(decision, approval_id="APR-7")
    proof = broker.approve(decision, approver_token=oidc.sign(), approval_id="APR-7")
    guard.call("email.send", args, lambda **k: k, proof=proof, approval_id="APR-7")
    with pytest.raises(ReplayError):
        guard.call("email.send", args, lambda **k: k, proof=proof, approval_id="APR-7")


def test_token_without_the_approver_claim_is_denied(setup):
    oidc, guard, broker = setup
    decision, _ = _pending(guard)
    broker.request(decision, approval_id="APR-8")
    with pytest.raises(ApprovalDenied, match="no 'email' claim"):
        broker.approve(decision, approver_token=oidc.sign(email=None), approval_id="APR-8")
