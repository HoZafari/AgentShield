# AgentShield

**Enterprise Agentic AI Security — identity-aware authorisation, runtime policy enforcement and tamper-evident audit events.**

AgentShield is an open-source research and engineering project exploring how enterprise AI agents can be governed with least privilege, explicit tool permissions, risk-based approval gates and verifiable audit trails.

> **Status: research reference implementation (0.3.x).** Working reference implementation, not a production security boundary. It has not undergone independent security review, penetration testing or high-availability validation.

## Try the interactive security lab

Run `pip install -e '.[dev]'` then `python -m agentshield.playground` and open http://127.0.0.1:8765. Five fixed scenarios execute real local proof checks and synthetic handlers; no external tools, credentials or arbitrary inputs.

[SDK and framework adapters](docs/SDK_AND_PLAYGROUND.md) · [Research working paper](research/proof_bound_execution.md) · [GitHub Projects board setup](docs/PROJECTS_BOARD.md)

## Durable execution research

[PostgreSQL transactional effect boundary](docs/TRANSACTIONAL_SINK.md) · [Publication and independent-review checklist](docs/PUBLICATION_CHECKLIST.md). The optional PostgreSQL lab serializes revocation and one synthetic effect per approval; it is not integrated into the default API or a production service.

## Offline browser playground

[Browser laboratory source](docs/playground.html) · [0.4.0rc1 release notes](docs/RELEASE_0.4.0rc1.md). Download the HTML to execute seven fixed Web Crypto experiments locally without a service. This is a separate educational in-memory model, not the Python proof format or a production boundary.

## Portfolio navigation

[Project showcase](docs/index.html) (static HTML source; open locally for the rendered page) · [Roadmap](docs/ROADMAP.md) · [Architecture decisions](docs/adr/README.md) · [Release notes draft](docs/RELEASE_NOTES.md) · [SPIRE identity lab](docs/SPIRE_LAB.md)

## Start here: five-project security integration

[![CI](https://github.com/HoZafari/AgentShield/actions/workflows/ci.yml/badge.svg)](https://github.com/HoZafari/AgentShield/actions/workflows/ci.yml)
[![Integration](https://github.com/HoZafari/AgentShield/actions/workflows/portfolio.yml/badge.svg)](https://github.com/HoZafari/AgentShield/actions/workflows/portfolio.yml)

**[Architecture, reproducible demo and evidence map](docs/PORTFOLIO.md)** · **[Proof-bound execution](docs/EXECUTION_BOUNDARY.md)**

The integration exercises real components across all five public repositories using synthetic fixtures, exact action proofs and pinned source revisions. It does not execute live cloud or SOC actions.

## Security assurance

[Reproducible adversarial evaluation and enterprise acceptance gates](docs/ASSURANCE.md): labelled authorization cases, concurrent replay, restart checks, and measured local verification latency. Developer-authored tests are not an independent pentest or production certification.

## Runtime validation

[Runtime validation and evidence](docs/RUNTIME_VALIDATION.md) · [Verified TLS and TLC models](docs/MTLS_AND_FORMAL.md). See the actual Actions runs for lab results and limitations.

## Advanced control-plane lab

- [Identity, bounded delegation and adaptive trust](docs/CONTROL_PLANE.md)
- [Local model evaluation, artifact pins and assurance dashboard](docs/EVALUATION_AND_PROVENANCE.md)
- [Container isolation, Helm templates and abstract security model](docs/LAB_DEPLOYMENT.md)

These are reference components and reproducible experiments, not a fully deployed enterprise platform. See each document for evidence and residual risks.

## Security design

- Agent identity is authenticated independently from model prompts and tool arguments.
- Tool and action access is explicitly allowlisted.
- **Risk is assigned by server-side policy**, never trusted from an agent-supplied request.
- Unclassified operations fail closed into the critical approval tier.
- A separate identity with the `approval_reviewer` role must review high/critical requests; the requesting agent cannot approve its own operation.
- Audit events are recorded in a local JSONL SHA-256 hash chain.

## Architecture

See the detailed [architecture and security-boundary document](docs/ARCHITECTURE.md) and the [version changelog](CHANGELOG.md).

```mermaid
flowchart LR
    A[Agent] -->|Agent credential| B[Identity Registry]
    B --> C[Policy Engine]
    C -->|Policy-derived risk| D{Decision}
    D -->|Low / Medium| E[Allow or Deny]
    D -->|High / Critical| F[Pending Approval]
    R[Independent Reviewer] -->|Reviewer credential| F
    E --> G[Hash-chain Audit]
    F --> G
    G --> H[Audit Verification]
```

## Quick start

```bash
git clone https://github.com/HoZafari/AgentShield.git
cd AgentShield
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Generate two distinct credentials:

```bash
python scripts/provision_demo.py
```

Set the generated values in your shell (do not commit them):

```bash
export AGENTSHIELD_DEMO_KEY="<agent-key>"
export AGENTSHIELD_REVIEWER_KEY="<reviewer-key>"
uvicorn agentshield.api:app --reload
```

Example low-risk request:

```bash
curl -X POST http://127.0.0.1:8000/v1/authorize \
  -H "Authorization: Bearer $AGENTSHIELD_DEMO_KEY" \
  -H "Content-Type: application/json" \
  -d '{"tool":"ticketing","action":"read","resource":"INC-1042"}'
```

Example high-risk request (risk is derived by policy):

```bash
curl -X POST http://127.0.0.1:8000/v1/authorize \
  -H "Authorization: Bearer $AGENTSHIELD_DEMO_KEY" \
  -H "Content-Type: application/json" \
  -d '{"tool":"ticketing","action":"comment","resource":"INC-1042"}'
```

The response contains an `approval_id`. Submit a review using the separate reviewer credential:

```bash
curl -X POST "http://127.0.0.1:8000/v1/approvals/<approval_id>/decision" \
  -H "Authorization: Bearer $AGENTSHIELD_REVIEWER_KEY" \
  -H "Content-Type: application/json" \
  -d '{"approved":true,"rationale":"Reviewed against the approval checklist."}'
```

## API

- `GET /health` — liveness check.
- `POST /v1/authorize` — evaluate a proposed tool request.
- `POST /v1/approvals/{approval_id}/decision` — approve/reject with an independent reviewer identity.
- `GET /v1/audit/verify` — verify the local audit hash chain.

The HTTP API evaluates requests; the separate ProofExecutor provides a proof-bound dispatch reference boundary. A downstream integration must authenticate context and enforce resource ACLs.

## Validation

```bash
pytest
ruff check .
```

A GitHub Actions workflow is configured to run the same test and lint checks on pushes to `main` and pull requests. See the live Actions results for the current revision.

## Known limitations

- Demo identities, policy and approvals are in-memory and reset on restart.
- API keys are a local bootstrap mechanism, not a substitute for OIDC workload identity or mTLS.
- The demo reviewer is a separate credential/role, but not a full enterprise approval system or independently administered identity provider.
- The audit chain is tamper-evident, not immutable; an attacker able to rewrite the whole file can recompute it.
- No distributed consistency, key rotation/revocation service, signed policy bundles, rate limiting or production deployment hardening.
- Never expose the demo API publicly or use it as the sole authorisation control for production actions.

## Research roadmap

OIDC workload identity; signed policy bundles; durable approvals and separation of duties; OpenTelemetry/SIEM export; agent-to-agent delegation; adversarial evaluation and performance benchmarks.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](docs/SECURITY.md) and [THREAT_MODEL.md](docs/THREAT_MODEL.md). Use synthetic data only. Do not commit credentials, customer data or proprietary logs.

## License

Apache License 2.0. See [LICENSE](LICENSE).


## Runtime threat inspection (v0.3.0)

AgentShield includes an explainable baseline detector for common prompt-injection indicators in untrusted user or retrieved content. It identifies instruction override, secret-exfiltration requests, tool-execution directives, privileged-instruction references, and suspicious payload instructions. The `RuntimeGuard` produces a risk score and a `block_and_escalate` or `allow_with_audit` outcome.

This component is deliberately a defence-in-depth signal, not a claim of complete prompt-injection prevention. Pattern-based detection has false positives and false negatives; authorization and least-privilege controls remain mandatory. See [Runtime architecture](docs/ARCHITECTURE.md#runtime-content-inspection-v030).
