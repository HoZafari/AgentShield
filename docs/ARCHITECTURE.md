# Architecture and Security Boundaries

## Purpose

AgentShield is a policy decision reference service for AI-agent tool requests. It authenticates an agent, evaluates a proposed operation against deterministic policy, and records the decision. It does **not** execute tools or make an unsafe downstream integration safe by itself.

## Request path

1. An agent sends a request with a bearer credential.
2. The API resolves the credential to an agent identity and roles.
3. The policy engine checks agent policy, tool allowlist, action allowlist and required roles.
4. The engine derives risk from the server-side operation map. The client cannot submit a risk value.
5. Low/medium requests receive an allow decision when policy permits them. High/critical requests enter a pending approval state. Unclassified operations are treated as critical.
6. A separate identity holding `approval_reviewer` can approve or reject. The requesting identity cannot approve its own request.
7. Authorization and approval decisions are appended to a local hash-chained JSONL audit log.

## Components

| Component | Responsibility | 0.2.0 implementation |
|---|---|---|
| FastAPI layer | Request validation and HTTP responses | FastAPI + Pydantic |
| Identity registry | Map credentials to agent identities and roles | In-memory registry; SHA-256 key digests |
| Policy engine | Deterministic authorization and risk derivation | Python policy objects; deny-by-default |
| Approval workflow | Gate high/critical operations | In-memory pending queue; distinct reviewer role |
| Audit log | Record decisions and detect accidental/tampering changes | Local JSONL SHA-256 hash chain |
| Downstream enforcement | Actually block/permit tool execution | External integration required; not included |

## Trust boundaries

- **Agent to API:** bearer credential is required. Production deployments should use TLS and preferably OIDC workload identity or mTLS.
- **API to policy engine:** the policy engine is deterministic and does not rely on model-generated explanations.
- **Reviewer to approval endpoint:** reviewer credentials are distinct from the demo agent credential. Production must integrate an independently administered identity provider and approval system.
- **AgentShield to tool executor:** this is a critical external boundary. The executor must enforce the decision and must not allow a direct bypass around AgentShield.
- **Process to audit storage:** the local hash chain detects changes to records when verified, but is not immutable against an attacker able to rewrite the complete file.

## Decision semantics

| Decision | Meaning |
|---|---|
| `allow` | Policy permits the proposed operation; downstream enforcement must still be applied |
| `deny` | Identity, role, tool or action check failed |
| `pending_approval` | A high/critical operation is queued; it is not permission to execute |

An approval response records the review outcome. The 0.2.0 demo does not yet provide a downstream execution token or callback. Integrators must not interpret a pending state as authorization.

## Known limitations

The registry, policy and approval state are process-local and reset on restart. There is no credential rotation/revocation API, distributed consistency, signed policy bundle, immutable audit backend, rate limiting, tenant isolation or independent approval service.

## Production evolution

A production architecture should add OIDC workload identity, mTLS, centralized policy distribution (for example OPA), signed/versioned policy bundles, durable approval orchestration, separation of duties backed by an enterprise IdP, audit checkpointing to immutable storage, SIEM/OpenTelemetry export, rate limits, secrets management, and independent penetration testing.


## Runtime content inspection (v0.3.0)

The `agentshield.runtime` module provides explainable, deterministic indicators for common prompt-injection patterns in user-supplied and retrieved content. It currently covers instruction override, secret-exfiltration requests, tool-execution directives, references to privileged instruction context, and suspicious encoded/executable payload instructions.

The `RuntimeGuard` aggregates severity weights into a bounded score and returns either `allow_with_audit` or `block_and_escalate`. This is a defence-in-depth signal, not a complete prompt-injection detector: regex rules can produce false positives and false negatives, and they do not establish semantic intent. Production deployments must retain independent tool authorization, least-privilege identities, data isolation, human approval for consequential actions, and model-/application-specific adversarial evaluation. A detector result must never be treated as permission to execute a tool.
