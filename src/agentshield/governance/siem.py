"""Turn AgentShield audit events into SIEM-ready records.

A security team does not want a bespoke log format. They want events their SIEM
already understands, so a flow decision shows up next to everything else and
their existing detections and dashboards apply. This module renders each audit
event in two widely ingested forms:

* Elastic Common Schema (ECS), the JSON shape Elastic, Splunk and Microsoft
  Sentinel all map cleanly. See the field reference at
  https://www.elastic.co/guide/en/ecs/current/index.html
* ArcSight Common Event Format (CEF), a single line for older collectors.

The mapping is deliberate and documented:

| verdict          | ECS event.type | ECS event.outcome | ECS event.kind | CEF severity |
|------------------|----------------|-------------------|----------------|--------------|
| allow            | allowed        | success           | event          | 2            |
| require_approval | info           | unknown           | alert          | 5            |
| deny             | denied         | failure           | alert          | 8            |

"outcome" describes whether the agent's action was allowed to proceed, so a
blocked attack is a `failure` outcome on an `alert`, which is what a SOC filters
for.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from agentshield import __version__

VENDOR = "AgentShield"
PRODUCT = "AgentShield"

# verdict -> (ecs_type, ecs_outcome, ecs_kind, ecs_severity_0_100, cef_severity_0_10)
_VERDICT = {
    "allow": ("allowed", "success", "event", 10, 2),
    "require_approval": ("info", "unknown", "alert", 50, 5),
    "deny": ("denied", "failure", "alert", 73, 8),
}


def _parts(event: dict[str, Any]) -> tuple[dict[str, Any], str, tuple[str, str, str, int, int]]:
    payload = event.get("payload", {})
    verdict = str(payload.get("verdict", "deny"))
    return payload, verdict, _VERDICT.get(verdict, _VERDICT["deny"])


def to_ecs(event: dict[str, Any]) -> dict[str, Any]:
    """Render one ``flow.decision`` audit event as an ECS document."""
    payload, verdict, (etype, outcome, kind, severity, _) = _parts(event)
    tool = payload.get("tool", "")
    reasons = payload.get("reasons", [])
    categories = ["configuration"] if verdict == "allow" else ["intrusion_detection", "configuration"]
    doc: dict[str, Any] = {
        "@timestamp": event.get("timestamp"),
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": kind,
            "category": categories,
            "type": [etype],
            "action": "agent-tool-call-decision",
            "outcome": outcome,
            "severity": severity,
            "id": event.get("event_id"),
            "module": "agentshield",
            "dataset": "agentshield.flow",
            "provider": "flow-guard",
            "reason": "; ".join(reasons) if reasons else f"flow {verdict}",
        },
        "observer": {"vendor": VENDOR, "product": PRODUCT, "version": __version__},
        "agentshield": {
            "verdict": verdict,
            "tool": tool,
            "reasons": list(reasons),
            "sources": list(payload.get("sources", [])),
            "input_digest": payload.get("input_digest"),
            "tenant": payload.get("tenant"),
        },
        "labels": {"tenant": payload.get("tenant"), "verdict": verdict},
        "tags": ["agentshield", "flow-control"],
        "message": f"Flow {verdict} for {tool}" + (f": {reasons[0]}" if reasons else ""),
    }
    if payload.get("subject"):
        doc["user"] = {"id": payload["subject"], "name": payload["subject"]}
    if payload.get("input_digest"):
        doc["hash"] = {"agent_input_sha256": payload["input_digest"]}
    return doc


def to_cef(event: dict[str, Any]) -> str:
    """Render one ``flow.decision`` audit event as a single CEF line."""
    payload, verdict, (_, outcome, _, _, cef_sev) = _parts(event)
    tool = payload.get("tool", "")
    reasons = payload.get("reasons", [])
    header = f"CEF:0|{VENDOR}|{PRODUCT}|{__version__}|flow.{verdict}|Agent flow {verdict}|{cef_sev}|"
    ext = {
        "act": verdict,
        "outcome": outcome,
        "deviceCustomString1": tool,
        "deviceCustomString1Label": "tool",
        "deviceCustomString2": payload.get("input_digest", ""),
        "deviceCustomString2Label": "inputDigest",
        "suser": payload.get("subject", ""),
        "cs3": payload.get("tenant", ""),
        "cs3Label": "tenant",
        "msg": "; ".join(reasons) if reasons else f"flow {verdict}",
        "externalId": event.get("event_id", ""),
        "rt": event.get("timestamp", ""),
    }
    body = " ".join(f"{k}={_cef_escape(str(v))}" for k, v in ext.items() if v != "")
    return header + body


def _cef_escape(value: str) -> str:
    # In the CEF extension, '=' and '\' are escaped; newlines are not allowed.
    return value.replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")


def is_flow_decision(event: dict[str, Any]) -> bool:
    return event.get("event_type") == "flow.decision"


def iter_ecs(audit_path: str | Path) -> Iterator[dict[str, Any]]:
    """Yield an ECS document for each flow decision in a hash-chain audit file."""
    with Path(audit_path).open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            if is_flow_decision(event):
                yield to_ecs(event)


def export_ndjson(audit_path: str | Path, out_path: str | Path, *,
                  renderer: Callable[[dict[str, Any]], dict[str, Any]] = to_ecs) -> int:
    """Convert an audit file to NDJSON a SIEM forwarder can tail. Returns the count.

    A forwarder (Filebeat, the Splunk universal forwarder, a Sentinel agent) then
    ships ``out_path`` with no extra parsing, since each line is already ECS.
    """
    count = 0
    with Path(out_path).open("w", encoding="utf-8") as out:
        for event in iter_ecs(audit_path) if renderer is to_ecs else _iter_rendered(audit_path, renderer):
            out.write(json.dumps(event, ensure_ascii=False) + "\n")
            count += 1
    return count


def _iter_rendered(audit_path: str | Path,
                   renderer: Callable[[dict[str, Any]], dict[str, Any]]) -> Iterator[dict[str, Any]]:
    with Path(audit_path).open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line and is_flow_decision(event := json.loads(line)):
                yield renderer(event)
