# AgentShield Threat Model (0.2.0)

## System and security objectives

AgentShield is a reference authorization service for AI agents. It evaluates proposed tool calls; it does not execute tools. Security objectives:

1. Authenticate the calling agent before evaluating requests.
2. Deny by default when identity or policy is missing.
3. Enforce tool/action allowlists and required roles.
4. Derive operation risk from server-side policy, never from agent-supplied fields.
5. Require a distinct reviewer identity with the `approval_reviewer` role for high/critical requests.
6. Record decisions in a tamper-evident local audit chain.

## Assets

- Agent and reviewer credentials and identity-to-role mappings.
- Authorization policies and operation risk classifications.
- Pending approval records.
- Audit events and their integrity metadata.
- Protected tools and resources downstream of the enforcement point.

## Trust boundaries

- Agent/orchestrator to API boundary.
- API to identity registry and policy engine.
- Separate reviewer identity to approval endpoint.
- AgentShield to downstream tool execution service.
- Local process/filesystem to audit log.

## Threat actors

- Malicious or compromised agent.
- Malicious user attempting to impersonate an agent or reviewer.
- Prompt-injected agent attempting an unauthorized tool call.
- Insider with excessive reviewer privileges.
- Attacker able to modify local audit files.
- Network attacker if TLS is absent or misconfigured.

## Key abuse cases and controls

| Threat | MVP control | Residual risk |
|---|---|---|
| Unknown agent impersonation | Bearer key lookup by digest | Static demo key; no rotation/revocation API |
| Tool misuse | Explicit allowlist | Policy is in-memory and static |
| Privilege escalation | Required role checks | Demo roles are not sourced from enterprise IdP |
| Risk downgrade by agent | Server-side operation risk map; client risk field rejected | Risk map is a small static demo policy |
| Self-approval | Separate reviewer role and credential; requester cannot approve own request | Demo identities share one process and are not independently administered |
| Audit alteration | SHA-256 hash chain | Whole-file rewrite can recompute chain |
| Request manipulation | Pydantic validation, extra fields forbidden | No rate limiting or request signing |
| Policy bypass | API returns decision only | Downstream PEP must enforce decision |

## Out of scope

- Model alignment or prompt filtering.
- Secure tool execution and sandboxing.
- Distributed consensus or immutable/WORM audit storage.
- Production OIDC, mTLS, key management and policy signing.
- Multi-tenant isolation and high availability.

## Required production extensions

Use OIDC workload identity or mTLS, short-lived credentials, a dedicated policy decision point, signed policy bundles, an independently administered approval identity domain, durable state, rate limiting, secrets management, TLS, SIEM export and independent security testing.
