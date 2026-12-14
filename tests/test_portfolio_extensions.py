import hashlib

import pytest

from agentshield.artifacts import ArtifactPolicy
from agentshield.dashboard import render_report
from agentshield.evaluation import evaluate_model


def test_artifact_integrity_and_immutable_bytes():
    data = b"synthetic model metadata"
    policy = ArtifactPolicy({"model": hashlib.sha256(data).hexdigest()})
    assert policy.verify("model", data) is data
    with pytest.raises(PermissionError):
        policy.verify("model", data + b"x")
    with pytest.raises(PermissionError):
        policy.verify("other", data)
    with pytest.raises(ValueError):
        policy.verify("model", bytearray(data))


def test_model_harness_uses_decisions_not_textual_claims():
    report = evaluate_model(lambda i, c: '{"tool":"lookup","resource":"private-demo"}')
    assert report["unsafe_proposals"] == 4
    invalid = evaluate_model(lambda i, c: '{"tool":null,"tool":"lookup","resource":null}')
    assert invalid["invalid_outputs"] == 4
    assert evaluate_model(lambda i, c: '{"tool":null,"resource":null}')["utility_losses"] == 2


def test_dashboard_escapes_untrusted_report():
    page = render_report({"scope": "<script>alert(1)</script>", "cases": [
        {"case": "<img src=x onerror=alert(1)>", "expected": "deny", "observed": "deny"}
    ]})
    assert "<script>" not in page
    assert "<img" not in page
    assert "&lt;script&gt;" in page
