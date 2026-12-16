import json

import pytest

from agentshield.integrations.soc.execution import ResponseExecutor
from agentshield.integrations.soc.proof_gate import canonical_input_digest


def context():
    return dict(subject="agent", tenant="bank", audience="soc", incident_id="i1",
                action="isolate_endpoint", target="host1", parameters={"reason": "test"},
                policy_version="p1", approval_id="a1", approval_digest="a" * 64)


def test_verification_precedes_immutable_dispatch():
    ctx = context()
    observed = []
    class Verifier:
        def verify_and_consume(self, token, **kw):
            assert kw["input_digest"] == canonical_input_digest({
                "incident_id": "i1", "action": "isolate_endpoint",
                "target": "host1", "parameters": {"reason": "test"}})
            ctx["parameters"]["reason"] = "mutated"
            observed.append("verified")
            return True

    def handler(tenant, incident, target, body):
        assert (tenant, incident, target) == ("bank", "i1", "host1")
        assert json.loads(body) == {"reason": "test"}
        observed.append("dispatched")
        return "ok"

    executor = ResponseExecutor(Verifier(), {"isolate_endpoint": handler})
    assert executor.execute("token", **ctx) == "ok"
    assert observed == ["verified", "dispatched"]


@pytest.mark.parametrize("decision", [None, False])
def test_failed_verifier_never_dispatches(decision):
    class Verifier:
        def verify_and_consume(self, token, **kw):
            return decision
    def handler(*args):
        pytest.fail("unauthorized dispatch")
    with pytest.raises(PermissionError):
        ResponseExecutor(Verifier(), {"isolate_endpoint": handler}).execute("token", **context())


def test_unknown_action_does_not_dispatch():
    with pytest.raises(PermissionError):
        ResponseExecutor(None, {}).execute("token", **context())
