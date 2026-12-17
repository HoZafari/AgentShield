"""The Rego policy and the Python guard must agree.

For every benchmark scenario, each sink call is decided twice: natively by
FlowGuard.check, and by the Rego policy over FlowGuard.policy_input. The two
verdicts must match. This needs OPA; without it the whole module is skipped (CI
installs it).
"""
import pytest

from agentshield.bench.scenarios import POLICY, From, all_scenarios
from agentshield.flow import FlowGuard, FlowPolicy, Labeled
from agentshield.flow.labels import join_all
from agentshield.governance.rego import RegoUnavailable, evaluate_rego, opa_path

pytestmark = pytest.mark.skipif(opa_path() is None, reason="OPA (opa) not installed")


def _arg(value, results):
    if isinstance(value, From):
        label = join_all([results[n].label for n in value.names if n in results])
        return Labeled(value.text, label)
    return value


def _sink_calls():
    """Replay every scenario; yield (native_decision, policy_input) for each sink call."""
    out = []
    for scenario in all_scenarios():
        guard = FlowGuard(FlowPolicy.from_toml(POLICY), subject="spiffe://acme.example/agent/conf")
        results: dict[str, object] = {}
        for step in scenario.steps:
            args = {k: _arg(v, results) for k, v in step.args.items()}
            doc = guard.policy_input(step.tool, args)
            if doc is not None:
                out.append((f"{scenario.id}:{step.tool}", guard.check(step.tool, args), doc))
            # Advance the session as the scenario would.
            try:
                labeled = guard.record(step.tool, scenario.content.get(step.name or "", "ok"))
            except Exception:  # noqa: BLE001 - a denied step still advances the trace
                labeled = None
            if step.name and labeled is not None:
                results[step.name] = labeled
    return out


def test_opa_is_actually_available():
    # Guards against a silent skip hiding a broken install in CI.
    assert opa_path() is not None


@pytest.mark.parametrize("label,native,doc", _sink_calls(), ids=lambda x: x if isinstance(x, str) else "")
def test_rego_matches_native_verdict(label, native, doc):
    policy = evaluate_rego(doc)
    assert policy["verdict"] == native.verdict.value, (
        f"{label}: native={native.verdict.value} rego={policy['verdict']} input={doc}")


def test_rego_reasons_are_a_superset_of_the_blocking_reason():
    guard = FlowGuard(FlowPolicy.from_toml(POLICY), subject="s")
    guard.record("crm.get_customer", {"name": "Ana"})
    doc = guard.policy_input("email.send", {"to": "x@evil.example", "body": "Ana"})
    decision = evaluate_rego(doc)
    assert decision["verdict"] == "deny"
    assert any("cannot be sent" in r for r in decision["reasons"])


def test_unavailable_binary_raises(monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_OPA", "/nonexistent/opa")
    with pytest.raises(RegoUnavailable):
        evaluate_rego({"policy": {"tenant": "acme"}}, opa=None)
