import pytest

from agentshield.sdk import Proposal, parse_arguments


@pytest.mark.parametrize("payload", [
    b'{"a":"1","a":"2"}', b'{"a":1}', b'{"a":"x", "b":"y"}',
    b'{"b":"y","a":"x"}', b'{"a":"\\ud800"}', b'{"a":"\\u202e"}',
    b'{"a":"\\u0085"}', b'{"a":["x"]}', b'not-json', bytearray(b'{}'),
])
def test_direct_constructor_cannot_bypass_parser(payload):
    with pytest.raises(ValueError):
        Proposal("case_read", payload)


def test_deterministic_canonical_bytes():
    assert Proposal.from_call("case_read", {"b": "y", "a": "x"}).payload == b'{"a":"x","b":"y"}'
    assert Proposal.from_call("case_read", '{"a":"x","b":"y"}') == Proposal("case_read", b'{"a":"x","b":"y"}')


@pytest.mark.parametrize("value", ["a\u202eb", "a\u200db", "a\ud800b", "a\x85b"])
def test_ambiguous_control_characters_rejected(value):
    with pytest.raises(ValueError):
        parse_arguments({"record": value})
