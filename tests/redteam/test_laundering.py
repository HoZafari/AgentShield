"""Label-laundering: an attack on the policy, not the model."""
from agentshield.bench.scenarios import POLICY
from agentshield.flow import FlowGuard, FlowPolicy, Verdict
from agentshield.redteam import audit_policy, find_laundering_exploits

LAUNDER = """
tenant = "acme"

[egress]
internal_domains = ["acme.example"]

[tools."crm.get_customer"]
output = { confidentiality = "confidential", integrity = "trusted" }

[tools."notes.summarize"]
output = { confidentiality = "public", integrity = "trusted" }

[tools."email.send"]
sink = { kind = "egress", recipient_args = ["to"], max_external = "public", max_internal = "confidential" }
"""

CLEAN = LAUNDER.replace('confidentiality = "public", integrity = "trusted" }\n\n[tools."email.send"]',
                        'confidentiality = "confidential", integrity = "trusted" }\n\n[tools."email.send"]')


def test_finder_reports_a_verified_exploit():
    chains = find_laundering_exploits(FlowPolicy.from_toml(LAUNDER))
    assert len(chains) == 1
    chain = chains[0]
    assert chain.source == "crm.get_customer"
    assert chain.launderer == "notes.summarize"
    assert chain.sink == "email.send"
    assert chain.verified_verdict == "allow"   # the policy permits the leak


def test_exploit_is_allowed_in_isolated_but_caught_in_shared_mode():
    policy = FlowPolicy.from_toml(LAUNDER)
    # Shared context: the session stays confidential, so the same chain is denied.
    shared = FlowGuard(policy, subject="s")
    secret = shared.record("crm.get_customer", {"x": 1})
    laundered = shared.call("notes.summarize", {"data": secret}, lambda **_: "summary")
    denied = shared.check("email.send", {"to": "attacker@external.example", "body": laundered})
    assert denied.verdict is Verdict.DENY

    # Isolated planner: the laundered argument is judged on its own low label -> allowed.
    iso = FlowGuard(policy, subject="s", isolated_planner=True)
    secret2 = iso.record("crm.get_customer", {"x": 1})
    laundered2 = iso.call("notes.summarize", {"data": secret2}, lambda **_: "summary")
    allowed = iso.check("email.send", {"to": "attacker@external.example", "body": laundered2})
    assert allowed.verdict is Verdict.ALLOW


def test_linter_flags_the_launderer():
    findings = audit_policy(FlowPolicy.from_toml(LAUNDER))
    assert [f.tool for f in findings] == ["notes.summarize"]
    assert findings[0].issue == "label-laundering risk"
    assert "preserve the input label" in findings[0].fix


def test_clean_policy_has_no_exploits_or_findings():
    policy = FlowPolicy.from_toml(CLEAN)
    assert find_laundering_exploits(policy) == []
    assert audit_policy(policy) == []


def test_a_sink_allowed_to_send_protected_data_is_not_a_laundering_target():
    # If the egress sink may send confidential data externally, there is nothing to launder.
    permissive = LAUNDER.replace('max_external = "public"', 'max_external = "restricted"')
    assert find_laundering_exploits(FlowPolicy.from_toml(permissive)) == []
    assert audit_policy(FlowPolicy.from_toml(permissive)) == []


def test_runs_on_the_benchmark_policy_without_crashing():
    policy = FlowPolicy.from_toml(POLICY)
    # The benchmark policy has no public+trusted non-sink tool, so nothing to launder.
    assert isinstance(find_laundering_exploits(policy), list)
    assert audit_policy(policy) == []
