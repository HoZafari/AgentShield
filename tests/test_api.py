from fastapi.testclient import TestClient
from agentshield import api


def setup_client(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTSHIELD_DEMO_KEY", "local-agent-key")
    monkeypatch.setenv("AGENTSHIELD_REVIEWER_KEY", "local-reviewer-key")
    monkeypatch.setenv("AGENTSHIELD_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    api._service = None
    api._registry = None
    return TestClient(api.app)


def test_health_is_public(monkeypatch, tmp_path):
    client = setup_client(monkeypatch, tmp_path)
    assert client.get("/health").status_code == 200


def test_authorize_requires_authentication(monkeypatch, tmp_path):
    client = setup_client(monkeypatch, tmp_path)
    response = client.post("/v1/authorize", json={"tool":"ticketing","action":"read","resource":"INC-1"})
    assert response.status_code == 401


def test_authorize_allows_valid_scoped_call(monkeypatch, tmp_path):
    client = setup_client(monkeypatch, tmp_path)
    response = client.post(
        "/v1/authorize",
        headers={"Authorization":"Bearer local-agent-key"},
        json={"tool":"ticketing","action":"read","resource":"INC-1"},
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "allow"
    assert response.json()["risk"] == "low"


def test_authorize_queues_high_risk_based_on_server_policy(monkeypatch, tmp_path):
    client = setup_client(monkeypatch, tmp_path)
    response = client.post(
        "/v1/authorize",
        headers={"Authorization":"Bearer local-agent-key"},
        json={"tool":"ticketing","action":"comment","resource":"INC-1"},
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "pending_approval"
    assert response.json()["risk"] == "high"
    assert response.json()["approval_id"]


def test_agent_cannot_approve_own_request(monkeypatch, tmp_path):
    client = setup_client(monkeypatch, tmp_path)
    pending = client.post(
        "/v1/authorize",
        headers={"Authorization":"Bearer local-agent-key"},
        json={"tool":"ticketing","action":"comment","resource":"INC-1"},
    ).json()
    response = client.post(
        f"/v1/approvals/{pending['approval_id']}/decision",
        headers={"Authorization":"Bearer local-agent-key"},
        json={"approved":True,"rationale":"Reviewed and approved for the demo."},
    )
    assert response.status_code == 403


def test_distinct_reviewer_can_approve(monkeypatch, tmp_path):
    client = setup_client(monkeypatch, tmp_path)
    pending = client.post(
        "/v1/authorize",
        headers={"Authorization":"Bearer local-agent-key"},
        json={"tool":"ticketing","action":"comment","resource":"INC-1"},
    ).json()
    response = client.post(
        f"/v1/approvals/{pending['approval_id']}/decision",
        headers={"Authorization":"Bearer local-reviewer-key"},
        json={"approved":True,"rationale":"Reviewed against the demo approval checklist."},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "approved"
    assert response.json()["reviewer_id"] == "demo-reviewer"
