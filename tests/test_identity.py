from agentshield.identity import IdentityRegistry


def test_registry_authenticates_registered_key():
    registry = IdentityRegistry()
    key = registry.register("agent-a", {"support"}, api_key="test-secret")
    assert registry.authenticate(key).agent_id == "agent-a"


def test_registry_rejects_unknown_key():
    registry = IdentityRegistry()
    assert registry.authenticate("not-a-valid-key") is None