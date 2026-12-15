import pytest
from fastapi.testclient import TestClient

from agentshield.playground import SCENARIOS, app, simulate
from agentshield.sdk import Proposal, from_langchain, parse_arguments


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_actual_security_scenarios(name):
    result = simulate(name)
    assert result["passed"]
    assert result["synthetic_dispatches"] == SCENARIOS[name][2]


@pytest.mark.parametrize("raw", ['{"x":"1","x":"2"}', {"x": ["nested"]}, {"x": 1}, {"x": ""}, {"x": "a\x00b"}])
def test_parser_fails_closed(raw):
    with pytest.raises(ValueError):
        parse_arguments(raw)


def test_langchain_shape_and_snapshot():
    args = {"record": "case-demo"}
    proposal = from_langchain({"name": "case_read", "args": args, "type": "tool_call", "id": "test"})
    args["record"] = "changed"
    assert proposal == Proposal.from_call("case_read", {"record": "case-demo"})
    with pytest.raises(ValueError):
        from_langchain({"name": "case_read", "args": {}, "tenant": "forged"})


def test_playground_http():
    client = TestClient(app)
    assert client.get("/").status_code == 200
    response = client.get("/?scenario=replay")
    assert response.status_code == 200
    assert "allowed → denied" in response.text
    assert response.headers["cache-control"] == "no-store"
    assert client.get("/?scenario=unknown").status_code == 400
    assert client.get("/", headers={"host": "untrusted.invalid"}).status_code == 400
