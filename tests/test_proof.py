import hashlib
import pytest
from agentshield.proof import (
    ExpiredProofError, ProofError, ProofIssuer, ReplayError, SQLiteReplayStore,
    approval_binding,
)

@pytest.fixture
def issuer(tmp_path):
    return ProofIssuer(issuer="agentshield", key_id="k1", keys={"k1": b"x" * 32},
        replay_store=SQLiteReplayStore(tmp_path / "replay.sqlite3"), max_ttl_seconds=120)

def context():
    values = {"subject": "agent:billing", "tenant": "tenant-a", "audience": "mcp://payments",
        "tool": "payments.refund", "action": "refund", "resource": "invoice:INV-42",
        "input_digest": hashlib.sha256(b'{"amount":10,"currency":"EUR"}').hexdigest(),
        "policy_version": "policy-7", "approval_id": "approval-99"}
    values["approval_digest"] = approval_binding(issuer="agentshield",
        **{k: values[k] for k in ("subject","tenant","audience","tool","action",
                                  "resource","input_digest","policy_version")})
    return values

def issue(issuer, now=1000, **overrides):
    args = context(); args.update(overrides)
    return issuer.issue(**args, ttl_seconds=60, now=now)

def verify(issuer, token, now=1001, **overrides):
    args = context(); args.update(overrides)
    return issuer.verify_and_consume(token, **args, now=now)

def test_valid_proof_is_consumed_once(issuer):
    token = issue(issuer)
    assert verify(issuer, token).resource == "invoice:INV-42"
    with pytest.raises(ReplayError): verify(issuer, token)

def test_tampering_is_rejected_before_consumption(issuer):
    token = issue(issuer); parts = token.split(".")
    parts[2] = parts[2][:-2] + "AA"
    with pytest.raises(ProofError): verify(issuer, ".".join(parts))
    assert verify(issuer, token).action == "refund"

@pytest.mark.parametrize("field,value", [
    ("subject","agent:admin"),("tenant","tenant-b"),("audience","mcp://other"),
    ("tool","shell.exec"),("action","delete"),("resource","invoice:INV-43"),
    ("input_digest","0"*64),("policy_version","policy-8"),
    ("approval_id","approval-other"),("approval_digest","f"*64)])
def test_context_substitution_is_rejected(issuer, field, value):
    with pytest.raises(ProofError): verify(issuer, issue(issuer), **{field:value})

def test_expired_proof_is_rejected(issuer):
    with pytest.raises(ExpiredProofError): verify(issuer, issue(issuer, now=1000), now=1060)

def test_future_issued_proof_is_rejected(issuer):
    with pytest.raises(ProofError, match="future"): verify(issuer, issue(issuer, now=2000), now=1000)

def test_overlong_ttl_is_rejected(issuer):
    with pytest.raises(ProofError):
        issuer.issue(**context(), ttl_seconds=121, now=1000)

def test_wrong_approval_digest_cannot_be_issued(issuer):
    args = context()
    args["approval_digest"] = "0" * 64
    with pytest.raises(ProofError, match="approval digest"):
        issuer.issue(**args, ttl_seconds=60, now=1000)

def test_key_rotation_keeps_old_verification_key(tmp_path):
    store = SQLiteReplayStore(tmp_path / "replay.db")
    old = ProofIssuer(issuer="agentshield", key_id="old", keys={"old":b"a"*32}, replay_store=store)
    token = issue(old)
    rotated = ProofIssuer(issuer="agentshield", key_id="new",
        keys={"new":b"b"*32,"old":b"a"*32}, replay_store=store)
    assert verify(rotated, token).key_id == "old"

def test_invalid_key_material_is_rejected(tmp_path):
    with pytest.raises(ProofError):
        ProofIssuer(issuer="agentshield", key_id="weak", keys={"weak":b"short"},
            replay_store=SQLiteReplayStore(tmp_path / "replay.db"))

def test_ephemeral_replay_store_is_rejected():
    with pytest.raises(ProofError, match="in-memory"):
        SQLiteReplayStore(":memory:")

@pytest.mark.parametrize("suffix", ["=", "!", "\n"])
def test_noncanonical_signature_is_rejected(issuer, suffix):
    token = issue(issuer)
    with pytest.raises(ProofError):
        verify(issuer, token + suffix)
    assert verify(issuer, token).action == "refund"

@pytest.mark.parametrize("ttl", [True, 1.5])
def test_noninteger_ttl_rejected_at_issuance(issuer, ttl):
    with pytest.raises(ProofError):
        issuer.issue(**context(), ttl_seconds=ttl, now=1000)

@pytest.mark.parametrize("path", ["", "file::memory:"])
def test_unsafe_replay_paths_rejected(path):
    with pytest.raises(ProofError):
        SQLiteReplayStore(path)
