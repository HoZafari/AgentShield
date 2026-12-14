from fastapi.testclient import TestClient
from agentshield import api


def test_monitor_auth_and_no_sensitive_data(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTSHIELD_DEMO_KEY", "demo-agent-test-only")
    monkeypatch.setenv("AGENTSHIELD_REVIEWER_KEY", "demo-reviewer-test-only")
    monkeypatch.setenv("AGENTSHIELD_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(api, "_service", None)
    monkeypatch.setattr(api, "_registry", None)
    client = TestClient(api.app)
    assert client.get("/v1/monitor").status_code == 401
    assert client.get("/v1/monitor", headers={"Authorization": "Bearer demo-agent-test-only"}).status_code == 403
    response = client.get("/v1/monitor", headers={"Authorization": "Bearer demo-reviewer-test-only"})
    assert response.status_code == 200
    assert "Audit integrity: valid" in response.text
    assert "demo-reviewer-test-only" not in response.text
    assert response.headers["cache-control"] == "no-store"
