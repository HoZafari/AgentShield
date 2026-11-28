from agentshield.identity import AgentIdentity
from agentshield.models import AuthorizationRequest, RiskLevel
from agentshield.policy import AgentPolicy, PolicyEngine


def setup_engine():
    return PolicyEngine({
        "agent-a": AgentPolicy(
            frozenset({"tickets"}),
            frozenset({"read", "delete"}),
            frozenset({"support"}),
            {"tickets:read": RiskLevel.LOW, "tickets:delete": RiskLevel.CRITICAL},
        )
    })


def test_permits_allowlisted_request_with_required_role():
    result = setup_engine().evaluate(
        AgentIdentity("agent-a", frozenset({"support"})),
        AuthorizationRequest(tool="tickets", action="read", resource="INC-1"),
    )
    assert result.decision == "allow"
    assert result.risk == RiskLevel.LOW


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


def test_policy_assigns_critical_risk_and_requires_approval():
    result = setup_engine().evaluate(
        AgentIdentity("agent-a", frozenset({"support"})),
        AuthorizationRequest(tool="tickets", action="delete", resource="INC-1"),
    )
    assert result.decision == "pending_approval"
    assert result.requires_approval
    assert result.risk == RiskLevel.CRITICAL


def test_client_cannot_supply_or_lower_risk():
    from pydantic import ValidationError
    import pytest

    with pytest.raises(ValidationError):
        AuthorizationRequest(tool="tickets", action="delete", resource="INC-1", risk="low")


def test_unclassified_operation_fails_closed_to_critical_approval():
    engine = PolicyEngine({
        "agent-a": AgentPolicy(
            frozenset({"tickets"}), frozenset({"read", "export"}), frozenset({"support"}),
            {"tickets:read": RiskLevel.LOW},
        )
    })
    result = engine.evaluate(
        AgentIdentity("agent-a", frozenset({"support"})),
        AuthorizationRequest(tool="tickets", action="export", resource="INC-1"),
    )
    assert result.decision == "pending_approval"
    assert result.risk == RiskLevel.CRITICAL
