import hashlib

import pytest

from agentshield.execution import ProofExecutor
from agentshield.proof import ProofError, ProofIssuer, ReplayError, SQLiteReplayStore, approval_binding


def setup(tmp_path):
    verifier = ProofIssuer(issuer="issuer", key_id="k1", keys={"k1": b"x" * 32},
                           replay_store=SQLiteReplayStore(tmp_path / "replay.db"))
    payload = b'{"value":10}'
    ctx = dict(subject="agent", tenant="bank", audience="executor", tool="billing",
               action="read", resource="invoice:1", policy_version="p1")
    digest = hashlib.sha256(payload).hexdigest()
    approval = approval_binding(issuer="issuer", input_digest=digest, **ctx)
    ctx.update(approval_id="a1", approval_digest=approval)
    token = verifier.issue(input_digest=digest, **ctx)
    return verifier, token, payload, ctx


def test_exact_bytes_and_single_dispatch(tmp_path):
    verifier, token, payload, ctx = setup(tmp_path)
    seen = []
    executor = ProofExecutor(verifier, {("billing", "read"): lambda grant, body: seen.append(body)})
    with pytest.raises(ProofError):
        executor.execute(token, payload=b"changed", **ctx)
    assert seen == []
    executor.execute(token, payload=payload, **ctx)
    with pytest.raises(ReplayError):
        executor.execute(token, payload=payload, **ctx)
    assert seen == [payload]


def test_unregistered_action_never_dispatches(tmp_path):
    verifier, token, payload, ctx = setup(tmp_path)
    with pytest.raises(PermissionError):
        ProofExecutor(verifier, {}).execute(token, payload=payload, **ctx)


def test_handler_failure_does_not_restore_authority(tmp_path):
    verifier, token, payload, ctx = setup(tmp_path)
    def fail(grant, body):
        raise RuntimeError("handler failed")
    executor = ProofExecutor(verifier, {("billing", "read"): fail})
    with pytest.raises(RuntimeError):
        executor.execute(token, payload=payload, **ctx)
    with pytest.raises(ReplayError):
        executor.execute(token, payload=payload, **ctx)
