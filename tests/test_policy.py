from agentshield.identity import AgentIdentity
from agentshield.models import AuthorizationRequest
from agentshield.policy import AgentPolicy, PolicyEngine


def setup_engine():
    return PolicyEngine({"agent-a": AgentPolicy(frozenset({"tickets"}), frozenset({"read"}), frozenset({"support"}))})


def test_permits_allowlisted_request_with_required_role():
    result = setup_engine().evaluate(
        AgentIdentity("agent-a", frozenset({"support"})),
        AuthorizationRequest(tool="tickets", action="read", resource="INC-1"),
    )
    assert result.decision == "allow"


def test_denies_unknown_agent():
    result = setup_engine().evaluate(
        AgentIdentity("unknown", frozenset({"support"})),
        AuthorizationRequest(tool="tickets", action="read", resource="INC-1"),
    )
    assert result.decision == "deny"
    assert result.reason == "agent_has_no_policy"


def test_denies_unlisted_tool():
    result = setup_engine().evaluate(
        AgentIdentity("agent-a", frozenset({"support"})),
        AuthorizationRequest(tool="shell", action="read", resource="host-1"),
    )
    assert result.decision == "deny"
    assert result.reason == "tool_not_allowlisted"


def test_high_risk_requires_human_approval():
    result = setup_engine().evaluate(
        AgentIdentity("agent-a", frozenset({"support"})),
        AuthorizationRequest(tool="tickets", action="read", resource="INC-1", risk="critical"),
    )
    assert result.decision == "pending_approval"
    assert result.requires_approval