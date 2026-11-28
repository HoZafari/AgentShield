import json
from agentshield.audit import HashChainAuditLog


def test_hash_chain_verifies(tmp_path):
    log = HashChainAuditLog(tmp_path / "events.jsonl")
    log.append("test", {"value": 1})
    log.append("test", {"value": 2})
    assert log.verify()["valid"] is True
    assert log.verify()["events"] == 2


def test_hash_chain_detects_tampering(tmp_path):
    path = tmp_path / "events.jsonl"
    log = HashChainAuditLog(path)
    log.append("test", {"value": 1})
    event = json.loads(path.read_text())
    event["payload"]["value"] = 999
    path.write_text(json.dumps(event) + "\n")
    result = log.verify()
    assert result["valid"] is False
    assert result["reason"] == "event_hash_mismatch"


def test_hash_chain_rejects_non_object_record(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text("[]\n", encoding="utf-8")
    result = HashChainAuditLog(path).verify()
    assert result["valid"] is False
    assert result["reason"] == "malformed_event"
