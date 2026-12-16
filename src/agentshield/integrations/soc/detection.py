from __future__ import annotations

from agentshield.integrations.soc.models import Detection, SecurityEvent, Severity


class DetectionEngine:
    """Deterministic baseline detections with defensive event-field validation."""

    def evaluate(self, event: SecurityEvent) -> tuple[Detection, ...]:
        raw_attrs = event.attributes
        if raw_attrs is None:
            attrs: dict[str, object] = {}
        elif isinstance(raw_attrs, dict):
            attrs = raw_attrs
        else:
            return (Detection("SOC-DATA-001", "Malformed security telemetry", Severity.MEDIUM,
                              "T1562", "Event attributes must be an object."),)

        findings: list[Detection] = []
        if event.event_type == "authentication_failure":
            try:
                failures = int(attrs.get("failures_5m", "0"))
                if failures < 0:
                    raise ValueError
            except (TypeError, ValueError):
                findings.append(Detection("SOC-DATA-001", "Malformed security telemetry", Severity.MEDIUM,
                                          "T1562", "failures_5m must be a non-negative integer."))
            else:
                if failures >= 10:
                    findings.append(Detection("SOC-AUTH-001", "Potential password spraying", Severity.HIGH,
                                              "T1110.003", "At least ten authentication failures were reported in five minutes."))

        if event.event_type == "cloud_credential_use":
            country = attrs.get("new_country", "false")
            if not isinstance(country, str) or country.lower() not in {"true", "false"}:
                findings.append(Detection("SOC-DATA-001", "Malformed security telemetry", Severity.MEDIUM,
                                          "T1562", "new_country must be true or false."))
            elif country.lower() == "true":
                findings.append(Detection("SOC-IAM-002", "Credential use from a new country", Severity.HIGH,
                                          "T1078", "Credential use originated from a country not previously observed by the source."))

        if event.event_type == "process_execution":
            parent = attrs.get("parent_process", "")
            child = attrs.get("child_process", "")
            if not isinstance(parent, str) or not isinstance(child, str):
                findings.append(Detection("SOC-DATA-001", "Malformed security telemetry", Severity.MEDIUM,
                                          "T1562", "Process names must be strings."))
            elif parent.lower() in {"winword.exe", "excel.exe", "outlook.exe"} and child.lower() in {"powershell.exe", "cmd.exe", "wscript.exe"}:
                findings.append(Detection("SOC-ENDPOINT-003", "Office spawned a script interpreter", Severity.CRITICAL,
                                          "T1204.002", "An Office process spawned a script-capable child process."))

        if event.event_type == "cloud_audit":
            action = attrs.get("action", "")
            if not isinstance(action, str):
                findings.append(Detection("SOC-DATA-001", "Malformed security telemetry", Severity.MEDIUM,
                                          "T1562", "Cloud audit action must be a string."))
            elif action == "disable_logging":
                findings.append(Detection("SOC-CLOUD-004", "Cloud audit logging disabled", Severity.CRITICAL,
                                          "T1562.008", "A cloud control-plane event disabled audit logging."))
        return tuple(findings)
