# AgentShield

**Enterprise Agentic AI Security — identity-aware authorisation, runtime policy enforcement and tamper-evident audit events.**

AgentShield is an open-source research and engineering project exploring how enterprise AI agents can be governed with least privilege, explicit tool permissions, risk-based approval gates and verifiable audit trails.

> **Status: 0.1.0 research MVP.** This is a working reference implementation, not a production security boundary. It has not undergone independent security review, penetration testing or high-availability validation.

## Why AgentShield?

AI agents can call tools, access data and initiate actions. A prompt or model decision must never be treated as an authorisation decision. AgentShield separates the agent's authenticated identity from the requested action and evaluates each tool call against deterministic policy.

## Current capabilities

- API-key authentication for registered agents (keys are stored as SHA-256 digests; plaintext secrets are shown only during local provisioning).
- Explicit tool and action allowlists.
- Required-role checks.
- Risk-based deny-by-default approval gates for `high` and `critical` actions.
- FastAPI endpoints for authorisation, approval decisions and audit verification.
- JSONL audit events with a SHA-256 hash chain for tamper evidence.
- Unit and API tests with synthetic identities and data.

## Architecture

```mermaid
flowchart LR
    A[Agent / Orchestrator] -->|Bearer credential| B[FastAPI Auth]
    B --> C[Identity Registry]
    C --> D[Policy Engine]
    D -->|low / medium| E[Permit or Deny]
    D -->|high / critical| F[Approval Queue]
    E --> G[Hash-chained Audit Log]
    F --> G
    G --> H[Audit Verification]
```

## Quick start

Clone the repository and install the development dependencies:

```bash
git clone https://github.com/HoZafari/AgentShield.git
cd AgentShield
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Generate a local demo credential and copy the printed key into your environment:

```bash
python scripts/provision_demo.py
export AGENTSHIELD_DEMO_KEY="<paste-generated-key>"
uvicorn agentshield.api:app --reload
```

In another terminal, call the authorisation endpoint:

```bash
curl -X POST http://127.0.0.1:8000/v1/authorize \
  -H "Authorization: Bearer $AGENTSHIELD_DEMO_KEY" \
  -H "Content-Type: application/json" \
  -d '{"tool":"ticketing","action":"read","resource":"INC-1042","risk":"low"}'
```

## API

- `GET /health` — liveness check.
- `POST /v1/authorize` — evaluate a tool request.
- `POST /v1/approvals/{approval_id}/decision` — demo-only approval workflow.
- `GET /v1/audit/verify` — verify the local audit hash chain.

AgentShield evaluates requests; it does not execute tools. A separate downstream Policy Enforcement Point must enforce each decision and prevent bypass.

## Security model and limitations

- [Threat model](docs/THREAT_MODEL.md)
- [Security policy](docs/SECURITY.md)

Important limitations in 0.1.0:
- Demo identity registry and approval queue are in-memory.
- API key authentication is a bootstrap mechanism, not a replacement for workload identity, OIDC or mTLS.
- Hash chaining provides tamper evidence, not immutability.
- No distributed consistency, key rotation service, revocation propagation or policy-signing mechanism yet.
- Human approval is a reference workflow and is not integrated with an enterprise approval system.
- Never expose the demo API publicly or use it to authorise production actions.

## Research roadmap

1. OIDC workload identity and short-lived credentials.
2. Policy bundles with signed provenance and OPA integration.
3. Durable approval workflows with separation of duties.
4. OpenTelemetry traces and SIEM export.
5. Agent-to-agent delegation and token exchange.
6. Adversarial evaluation: confused deputy, replay, privilege escalation and policy bypass.
7. Benchmark latency, policy correctness and audit integrity.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Use synthetic data only; never submit credentials, customer data or proprietary logs.

## License

Apache License 2.0. See [LICENSE](LICENSE).
