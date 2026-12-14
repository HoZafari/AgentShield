import time
from dataclasses import replace

import pytest

from agentshield.authority import Authority, AuthorityRegistry, spiffe_identity
from agentshield.trust import TrustDecision, TrustSignals, require_existing_authority

A = "spiffe://bank.test/agent/a"
B = "spiffe://bank.test/agent/b"
P = frozenset({("case", "read", "c1"), ("case", "read", "c2")})


def registry():
    r = AuthorityRegistry(trust_domains=frozenset({"bank.test"}), max_depth=3)
    root = Authority("root", "t1", A, P, int(time.time()) + 120)
    r.register_root(root)
    return r, root


def test_attenuation_revocation_and_identity():
    r, root = registry()
    child = Authority("child", "t1", B, frozenset({("case", "read", "c1")}),
                      root.expires, "root")
    r.delegate(child, authenticated_delegator=A)
    ctx = dict(authenticated_subject=B, tenant="t1", tool="case", action="read", resource="c1")
    assert r.require("child", **ctx) == child
    for changes in ({"resource": "c2"}, {"tenant": "t2"}, {"authenticated_subject": A}):
        with pytest.raises(PermissionError):
            r.require("child", **dict(ctx, **changes))
    r.revoke("root")
    with pytest.raises(PermissionError):
        r.require("child", **ctx)


@pytest.mark.parametrize("changes", [
    {"tenant": "t2"}, {"subject": "spiffe://other.test/agent/b"},
    {"permissions": frozenset({("case", "write", "c1")})},
])
def test_delegation_cannot_expand(changes):
    r, root = registry()
    child = Authority("child", "t1", B, P, root.expires, "root")
    with pytest.raises(PermissionError):
        r.delegate(replace(child, **changes), authenticated_delegator=A)


def test_wrong_delegator_and_expiry():
    r, root = registry()
    child = Authority("child", "t1", B, P, root.expires, "root")
    with pytest.raises(PermissionError):
        r.delegate(child, authenticated_delegator=B)
    with pytest.raises(PermissionError):
        r.delegate(replace(child, expires=root.expires + 1), authenticated_delegator=A)


@pytest.mark.parametrize("uri", [
    "spiffe://bank.test/a/../b", "spiffe://bank.test/a?x=1",
    "spiffe://bank.test:443/a", "spiffe://bank.test/a%2Fb",
    "spiffe://bank.test/a//b", "https://bank.test/a",
])
def test_ambiguous_identity_rejected(uri):
    with pytest.raises(ValueError):
        spiffe_identity(uri)


def test_risk_cannot_grant_authority():
    s = TrustSignals(True, True, True, 0, 0, 100)
    assert require_existing_authority(False, s, now=100)[0] == TrustDecision.DENY
    assert require_existing_authority(True, s, now=100)[0] == TrustDecision.ALLOW
    assert require_existing_authority(True, s, now=161)[0] == TrustDecision.DENY
    assert require_existing_authority(True, replace(s, anomalies=1), now=100)[0] == TrustDecision.REVIEW
    assert require_existing_authority(True, replace(s, manifest_current=False), now=100)[0] == TrustDecision.DENY
