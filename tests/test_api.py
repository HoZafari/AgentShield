from fastapi.testclient import TestClient
from agentshield import api


def setup_client(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTSHIELD_DEMO_KEY", "local-test-key")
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
        headers={"Authorization":"Bearer local-test-key"},
        json={"tool":"ticketing","action":"read","resource":"INC-1","risk":"low"},
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "allow"


def test_authorize_queues_high_risk_call(monkeypatch, tmp_path):
    client = setup_client(monkeypatch, tmp_path)
    response = client.post(
        "/v1/authorize",
        headers={"Authorization":"Bearer local-test-key"},
        json={"tool":"ticketing","action":"comment","resource":"INC-1","risk":"critical"},
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "pending_approval"
    assert response.json()["approval_id"]