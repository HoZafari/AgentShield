from agentshield.integrations.soc.response import ResponseGate, ResponseRequest


def req(action="isolate_endpoint"):
    return ResponseRequest("inc-1", action, "host-1", "agent-1", "Suspected malware")


def test_destructive_action_requires_approval():
    result = ResponseGate().evaluate(req())
    assert not result.permitted and result.state == "pending_approval"


def test_requester_cannot_approve_own_action():
    result = ResponseGate().evaluate(req(), approved_by="agent-1")
    assert not result.permitted


def test_distinct_approval_authorises_known_destructive_action():
    result = ResponseGate().evaluate(req(), approved_by="analyst-7")
    assert result.permitted


def test_unknown_action_is_denied_by_default():
    result = ResponseGate().evaluate(req("wipe_entire_tenant"), approved_by="analyst-7")
    assert not result.permitted
    assert result.state == "denied"


def test_known_non_destructive_action_is_permitted():
    result = ResponseGate().evaluate(req("create_ticket"))
    assert result.permitted


def test_empty_target_is_denied():
    request = ResponseRequest("inc-1", "create_ticket", "", "agent-1", "reason")
    assert not ResponseGate().evaluate(request).permitted

def test_whitespace_requester_cannot_bypass_separation_of_duties():
    request = ResponseRequest("inc-1", "isolate_endpoint", "host-1", "agent-1 ", "reason")
    assert not ResponseGate().evaluate(request, approved_by="agent-1").permitted

def test_invalid_reviewer_type_fails_closed():
    assert not ResponseGate().evaluate(req(), approved_by=42).permitted

def test_noncanonical_reviewer_denied():
    assert not ResponseGate().evaluate(req(), approved_by=" analyst-7 ").permitted
