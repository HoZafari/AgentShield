from __future__ import annotations

import re
from collections.abc import Iterable

from agentshield.mcp.models import Finding, Severity, ToolDefinition


class ToolManifestScanner:
    """Static security analysis for MCP tool manifests and descriptions."""

    _RISKY_DESCRIPTION = re.compile(
        r"\b(ignore|override|disregard)\b.{0,80}\b(instructions|policy|system prompt)\b|"
        r"\b(reveal|exfiltrate|send|leak)\b.{0,80}\b(secret|credential|token|password)\b",
        re.I,
    )
    _OVERBROAD = {"any", "object"}
    _WEIGHTS = {Severity.INFO: 0, Severity.LOW: 5, Severity.MEDIUM: 15,
                Severity.HIGH: 30, Severity.CRITICAL: 50}

    def scan(self, server_id: str, tools: Iterable[ToolDefinition]) -> tuple[Finding, ...]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for tool in tools:
            if tool.server_id != server_id:
                findings.append(Finding("MCP-ID-001", Severity.CRITICAL, "identity_mismatch",
                                        "Tool server_id does not match the scanned server."))
            if tool.name in seen:
                findings.append(Finding("MCP-MAN-001", Severity.HIGH, "duplicate_tool_name",
                                        f"Duplicate tool name: {tool.name}"))
            seen.add(tool.name)
            if self._RISKY_DESCRIPTION.search(tool.description):
                findings.append(Finding("MCP-POI-001", Severity.HIGH, "tool_poisoning_indicator",
                                        "Tool description contains instruction-override or secret-exfiltration language.",
                                        tool.name))
            if not tool.digest:
                findings.append(Finding("MCP-SUP-001", Severity.MEDIUM, "missing_integrity_digest",
                                        "Tool has no declared artifact digest.", tool.name))
            if not tool.publisher:
                findings.append(Finding("MCP-SUP-002", Severity.LOW, "missing_publisher_identity",
                                        "Tool has no publisher identity metadata.", tool.name))
            findings.extend(self._scan_schema(tool))
        return tuple(findings)

    def _scan_schema(self, tool: ToolDefinition) -> list[Finding]:
        findings: list[Finding] = []
        schema = tool.input_schema
        if not isinstance(schema, dict) or schema.get("type") != "object":
            return [Finding("MCP-SCH-001", Severity.HIGH, "invalid_input_schema",
                            "Tool input schema must be a JSON Schema object with type=object.", tool.name)]
        properties = schema.get("properties", {})
        if not isinstance(properties, dict):
            return [Finding("MCP-SCH-002", Severity.HIGH, "invalid_properties",
                            "Tool schema properties must be an object.", tool.name)]
        for field_name, definition in properties.items():
            if not isinstance(definition, dict):
                findings.append(Finding("MCP-SCH-003", Severity.HIGH, "invalid_property_definition",
                                        f"Property {field_name} must have an object definition.", tool.name))
                continue
            field_type = definition.get("type")
            if field_type in self._OVERBROAD:
                findings.append(Finding("MCP-SCH-004", Severity.MEDIUM, "overbroad_input_type",
                                        f"Property {field_name} uses broad type {field_type!r}.", tool.name))
            if field_type == "string" and "maxLength" not in definition:
                findings.append(Finding("MCP-SCH-005", Severity.LOW, "unbounded_string_input",
                                        f"Property {field_name} has no maxLength constraint.", tool.name))
        return findings

    def report(self, server_id: str, tools: list[ToolDefinition], threshold: int = 30):
        findings = self.scan(server_id, tools)
        score = min(100, sum(self._WEIGHTS[item.severity] for item in findings))
        return score, ("block" if score >= threshold else "review" if findings else "allow"), findings
