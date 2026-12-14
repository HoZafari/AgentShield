import hashlib
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentshield.provenance import ArtifactClaim, PublisherVerifier


def test_signed_artifact_claim_binds_context_and_bytes():
    key = Ed25519PrivateKey.generate()
    data = b"synthetic model artifact"
    claim = ArtifactClaim("demo", hashlib.sha256(data).hexdigest(), "lab", "1", "inference", 200)
    signature = key.sign(claim.canonical_bytes())
    verifier = PublisherVerifier({"lab": key.public_key()})
    ctx = dict(expected_id="demo", expected_version="1", expected_purpose="inference", now=100)
    assert verifier.verify(claim, signature, data, **ctx) is data
    for changed in (replace(claim, version="2"), replace(claim, expires_at=300),
                    replace(claim, publisher="other")):
        with pytest.raises(PermissionError):
            verifier.verify(changed, signature, data, **ctx)
    with pytest.raises(PermissionError):
        verifier.verify(claim, signature, b"tampered", **ctx)
    with pytest.raises(PermissionError):
        verifier.verify(claim, signature, data, **dict(ctx, now=200))
    other_key = Ed25519PrivateKey.generate()
    with pytest.raises(PermissionError):
        verifier.verify(claim, other_key.sign(claim.canonical_bytes()), data, **ctx)
