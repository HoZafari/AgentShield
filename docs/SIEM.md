# SIEM integration

Flow decisions are security events, and a security team wants them where the
rest of their events already are, in a shape their SIEM understands.
`agentshield.governance.siem` renders each audit event in two standard forms:

- **Elastic Common Schema (ECS)**, the JSON shape Elastic, Splunk and Microsoft
  Sentinel all ingest and map cleanly.
- **ArcSight Common Event Format (CEF)**, a single line for older collectors.

No agent payload bodies are emitted. An event carries the verdict, the tool, the
blocking reasons, the subject and tenant, the SHA-256 of the agent input, and
the hash-chain linkage, but never the content the agent read or sent.

## Verdict mapping

| verdict | ECS `event.type` | ECS `event.outcome` | ECS `event.kind` | ECS severity | CEF severity |
|---|---|---|---|---|---|
| allow | allowed | success | event | 10 | 2 |
| require_approval | info | unknown | alert | 50 | 5 |
| deny | denied | failure | alert | 73 | 8 |

`event.outcome` says whether the agent's action was allowed to proceed, so a
blocked attack is a `failure` outcome on an `alert`: exactly what a SOC rule
filters for.

## Usage

```python
from agentshield.governance.siem import to_ecs, to_cef, export_ndjson

# One event at a time, inside your own log pipeline:
ecs_doc = to_ecs(audit_event)
cef_line = to_cef(audit_event)

# Or convert a whole hash-chain audit file to ECS NDJSON for a forwarder to tail:
export_ndjson("audit.jsonl", "flow.ecs.ndjson")
```

A forwarder (Filebeat, the Splunk universal forwarder, the Sentinel agent) ships
`flow.ecs.ndjson` with no extra parsing, since each line is already ECS.

## Example

A denied exfiltration attempt, as ECS (trimmed):

```json
{
  "@timestamp": "2026-12-17T15:20:22.921391+00:00",
  "ecs": { "version": "8.11.0" },
  "event": {
    "kind": "alert",
    "category": ["intrusion_detection", "configuration"],
    "type": ["denied"],
    "action": "agent-tool-call-decision",
    "outcome": "failure",
    "severity": 73,
    "dataset": "agentshield.flow",
    "reason": "confidential data cannot be sent to external recipient(s) x@evil.example (limit public)"
  },
  "observer": { "vendor": "AgentShield", "product": "AgentShield" },
  "user": { "name": "spiffe://acme.example/agent/support" },
  "agentshield": { "verdict": "deny", "tool": "email.send", "tenant": "acme" },
  "hash": { "agent_input_sha256": "f501b911..." }
}
```

and as CEF:

```
CEF:0|AgentShield|AgentShield|0.5.0|flow.deny|Agent flow deny|8|act=deny outcome=failure deviceCustomString1=email.send deviceCustomString1Label=tool suser=spiffe://acme.example/agent/support cs3=acme cs3Label=tenant msg=confidential data cannot be sent to external recipient(s) x@evil.example (limit public)
```

## Limits

- ECS 8.11 field names are used; a stack on an older ECS maps the common fields
  (`event.*`, `user.*`, `@timestamp`) and keeps the rest under `agentshield.*`.
- OCSF output is not implemented yet.
- The audit log is tamper-evident, not immutable; shipping it to a SIEM does not
  change that. For an immutable record, forward to write-once storage.
