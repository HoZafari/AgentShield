# AgentShield Threat Model (0.1.0)

## System and security objectives

AgentShield is a reference authorisation service for AI agents. It evaluates proposed tool calls; it does not execute tools.

1. Authenticate the calling agent before evaluating requests.
2. Deny by default when identity or policy is missing.
3. Enforce tool/action allowlists and required roles.
4. Require a human approval workflow for high/critical risk requests.
5. Record decisions in a tamper-evident local audit chain.

## Assets

Agent credentials and identity-to-role mappings; authorization policies; pending approval records; audit events and integrity metadata; protected downstream tools and resources.

## Trust boundaries

- Agent/orchestrator to API boundary.
- API to identity registry and policy engine.
- Approval reviewer to approval endpoint.
- AgentShield to downstream tool execution service.
- Local process/filesystem to audit log.

## Threat actors

Malicious or compromised agent; malicious user attempting impersonation; prompt-injected agent attempting an unauthorized tool call; insider with excessive reviewer privileges; attacker able to modify local audit files; network attacker if TLS is absent or misconfigured.

## Key abuse cases

| Threat | MVP control | Residual risk |
|---|---|---|
| Unknown agent impersonation | Bearer key lookup by digest | Static demo key; no rotation/revocation API |
| Tool misuse | Explicit allowlist | Policy is in-memory and static |
| Privilege escalation | Required role checks | Demo roles are not sourced from enterprise IdP |
| Dangerous action | High/critical approval gate | Demo reviewer separation is incomplete |
| Audit alteration | SHA-256 hash chain | Whole-file rewrite can recompute chain |
| Request manipulation | Pydantic validation, extra fields forbidden | No rate limiting or request signing |
| Policy bypass | API returns decision only | Downstream PEP must enforce decision |

## Out of scope

Model alignment, prompt filtering, production-grade identity federation, distributed policy consistency, durable workflow orchestration, immutable storage and high availability.

## Production hardening priorities

OIDC workload identity, mTLS, signed policy bundles, independent approval identities and separation of duties, durable state, rate limiting, externally anchored audit checkpoints, SIEM export, adversarial testing and independent security review.