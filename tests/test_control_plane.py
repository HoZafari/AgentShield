import hashlib
import time

import pytest

from agentshield.authority import Authority, AuthorityRegistry
from agentshield.control_plane import ControlPlane
from agentshield.execution import ProofExecutor
from agentshield.proof import ProofIssuer, SQLiteReplayStore, approval_binding
from agentshield.trust import TrustSignals


def test_delegation_risk_and_proof_interoperate(tmp_path):
    now = int(time.time())
    root = "spiffe://lab.test/root"
    child = "spiffe://lab.test/child"
    registry = AuthorityRegistry(trust_domains=frozenset({"lab.test"}))
    permissions = frozenset({("case", "read", "c1")})
    registry.register_root(Authority("root", "t", root, permissions, now + 120))
    registry.delegate(Authority("child", "t", child, permissions, now + 100, "root"),
                      authenticated_delegator=root)
    issuer = ProofIssuer(issuer="lab", key_id="k1", keys={"k1": b"x" * 32},
                         replay_store=SQLiteReplayStore(tmp_path / "replay.db"))
    body = b"demo"
    ctx = dict(subject=child, tenant="t", audience="worker", tool="case",
               action="read", resource="c1", policy_version="p1")
    digest = hashlib.sha256(body).hexdigest()
    binding = approval_binding(issuer="lab", input_digest=digest, **ctx)
    ctx.update(approval_id="a", approval_digest=binding)
    token = issuer.issue(input_digest=digest, **ctx)
    seen = []
    plane = ControlPlane(registry, ProofExecutor(issuer, {("case", "read"): lambda g, b: seen.append(b)}))
    with pytest.raises(PermissionError):
        plane.execute(token, grant_id="child", signals=TrustSignals(True, True, True, 1, 0, now),
                      payload=body, **ctx)
    assert not seen
    plane.execute(token, grant_id="child", signals=TrustSignals(True, True, True, 0, 0, now),
                  payload=body, **ctx)
    assert seen == [body]
    registry.revoke("root")
    with pytest.raises(PermissionError):
        plane.execute(token, grant_id="child", signals=TrustSignals(True, True, True, 0, 0, now),
                      payload=body, **ctx)
