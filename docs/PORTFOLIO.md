# Enterprise agent security engineering portfolio

A synthetic reference architecture demonstrating security invariants across five open-source components. The central policy boundary is outside the model. The lab demonstrates explicit action authorization, not autonomous access to infrastructure.

```mermaid
flowchart TD
  A[Untrusted agent proposal] --> B[Trusted policy and approval service]
  B --> C[AgentShield signed action grant]
  C --> D[RAGShield retrieval boundary]
  C --> E[MCP Guardian tool boundary]
  C --> F[SentinelOps response boundary]
  C --> G[CloudSentinel plan boundary]
  D --> H[Bounded security evidence]
  E --> H
  F --> H
  G --> H
  H --> I[Tamper-evident audit chain]
```

| Component | Implemented control | Evidence |
|---|---|---|
| AgentShield | Context-bound HMAC grants, replay consumption, dispatch allowlist | [execution boundary](EXECUTION_BOUNDARY.md) |
| [RAGShield](https://github.com/HoZafari/RAGShield) | Tenant isolation, credential quarantine, redacted findings | [privacy boundary](https://github.com/HoZafari/RAGShield/blob/main/docs/PRIVACY_BOUNDARY.md) |
| [MCP-Guardian](https://github.com/HoZafari/MCP-Guardian) | Manifest pins and argument-bound proof | [manifest integrity](https://github.com/HoZafari/MCP-Guardian/blob/main/docs/MANIFEST_INTEGRITY.md) |
| [SentinelOps-AI](https://github.com/HoZafari/SentinelOps-AI) | Approved response target and immutable dispatch | [response execution](https://github.com/HoZafari/SentinelOps-AI/blob/main/docs/RESPONSE_EXECUTION.md) |
| [CloudSentinel-AI](https://github.com/HoZafari/CloudSentinel-AI) | Static cloud plan findings, exact plan proof | [exposure coverage](https://github.com/HoZafari/CloudSentinel-AI/blob/main/docs/EXPOSURE_COVERAGE.md) |

## Reproduce the integration

From the repository root, with Git and Python 3.11+:

```sh
python -m venv .venv
source .venv/bin/activate
pip install -e .
bash scripts/run_portfolio_demo.sh
```

The runner fetches the four public dependencies at reviewed commit hashes, uses temporary local files and prints JSON assertion results. No credentials, model provider, cloud account or SIEM required. The demo deliberately issues approvals from trusted test code; it does not demonstrate a real human approval workflow. No external actions are executed.

## Security assurance boundaries

The exercise validates only explicit synthetic cases, not real-world attack coverage or performance. The HMAC issuer and verifier share secret material; only trusted services should hold it. Identity, production approval records, workload authentication, MCP transport pinning, resource ACLs, high availability, signed audit checkpoints and independent assessment remain integration requirements. Audit chains are tamper-evident, not immutable. Pattern scanners do not prove semantic safety. Do not equate passing CI with production certification.
