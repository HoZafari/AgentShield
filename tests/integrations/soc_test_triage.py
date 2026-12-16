from agentshield.integrations.soc.models import SecurityEvent, Severity
from agentshield.integrations.soc.triage import TriageService


def event(kind, attrs):
    return SecurityEvent("evt-1", "edr", kind, "user-1", "host-1", "2026-01-01T00:00:00Z", attributes=attrs)


def test_detects_password_spray_and_maps_mitre():
    result = TriageService().triage(event("authentication_failure", {"failures_5m": "14"}))
    assert result.severity == Severity.HIGH
    assert result.detections[0].mitre_technique == "T1110.003"
    assert result.requires_human_approval


def test_detects_office_child_process():
    result = TriageService().triage(event("process_execution", {"parent_process": "WINWORD.EXE", "child_process": "powershell.exe"}))
    assert result.severity == Severity.CRITICAL


def test_benign_event_is_low_and_retained():
    result = TriageService().triage(event("heartbeat", {}))
    assert result.severity == Severity.LOW
    assert not result.requires_human_approval


def test_malformed_failure_count_does_not_crash():
    result = TriageService().triage(event("authentication_failure", {"failures_5m": "many"}))
    assert any(item.rule_id == "SOC-DATA-001" for item in result.detections)
    assert result.severity == Severity.MEDIUM


def test_non_string_process_names_are_flagged():
    result = TriageService().triage(event("process_execution", {"parent_process": 12, "child_process": None}))
    assert any(item.rule_id == "SOC-DATA-001" for item in result.detections)


def test_new_country_detection_has_triage_recommendations():
    result = TriageService().triage(event("cloud_credential_use", {"new_country": "true"}))
    assert any(item.rule_id == "SOC-IAM-002" for item in result.detections)
    assert any("device posture" in item for item in result.recommended_actions)
