import pytest
from agentshield.sdk import SecureAdapter, parse_proposal

VALID = b'{"tool":"case","action":"read","resource":"c1","payload":{"b":2,"a":1}}'

def test_canonical_payload_and_single_dispatch():
    seen = []
    adapter = SecureAdapter(lambda p: "trusted-test-grant",
                            lambda g,p: seen.append((g,p)))
    adapter.invoke(VALID)
    assert len(seen) == 1
    assert seen[0][1].payload == b'{"a":1,"b":2}'

@pytest.mark.parametrize("raw", [
    b'{"tool":"a","tool":"b","action":"read","resource":"c1","payload":{}}',
    b'{"tool":"a","action":"read","resource":"c1","payload":{},"tenant":"admin"}',
    b'{"tool":"a","action":"read","resource":"c1","payload":NaN}',
    b'{"tool":"a","action":"read","resource":"c1","payload":{"x":1,"x":2}}',
    b'{"tool":"a","action":"read","resource":" c1","payload":{}}',
    b'\xff', b'x'*65537,
])
def test_invalid_proposals_never_reach_authorizer(raw):
    def forbidden(*args):
        pytest.fail("unexpected callback")
    with pytest.raises(ValueError):
        SecureAdapter(forbidden, forbidden).invoke(raw)

def test_denial_never_dispatches():
    with pytest.raises(PermissionError):
        SecureAdapter(lambda p: None, lambda *args: pytest.fail("dispatch")).invoke(VALID)

def test_no_retry_after_ambiguous_effect():
    calls = []
    def fail(*args):
        calls.append(1)
        raise RuntimeError("ambiguous effect")
    with pytest.raises(RuntimeError):
        SecureAdapter(lambda p: "grant", fail).invoke(VALID)
    assert calls == [1]
