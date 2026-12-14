# Security assurance: reproducible adversarial evaluation

This portfolio is an engineering reference, not a certified product. The assurance suite measures actual authorization decisions and synthetic handler dispatch, not the wording of a model response.

## Reproduce

Install AgentShield in a Python 3.11+ virtual environment and run:

```sh
pip install -e .
bash scripts/run_portfolio_demo.sh --assurance
```

The runner retrieves the four existing commit-pinned public dependencies and executes the synthetic cross-project scenarios plus a labelled set of authorization cases. It reports unexpected allows and denies, one-winner concurrent replay, durable replay after reopening the store, and measured verification throughput and latency for 256 unique grants with eight worker threads. A mismatch or unexpected exception fails CI. Results are hardware-dependent; no latency SLO is asserted. The benchmark does not include model inference, network latency or production traffic.

## Coverage and limitations

| Area | Evidence | Not established |
|---|---|---|
| Identity and authorization | Context, payload, signature, expiry, replay mutations and matched benign cases | External identity provider, authentic human approval, multi-region storage |
| RAG | Synthetic tenant isolation, injection and credential fixtures | Generalization to unseen natural language or live model attacks |
| MCP | Manifest drift and argument proof tests | Live server protocol fuzzing, DNS pinning, transport security |
| SOC | Synthetic dispatch and replay assertions | Real EDR/SIEM connector, reconciliation, operational rollback |
| Cloud | Static plan findings and digest binding | Real provider IAM simulation or infrastructure apply |
| Resilience | Local concurrent proof consumption and restart | HA, failover, backup restore, chaos engineering, sustained workload |

## Enterprise acceptance gates (not yet executed)

Require a staging environment representative of the intended production deployment; approved synthetic or sanitized datasets; external workload identity and KMS/HSM-backed signing; independently administered approvals; shared durable replay state with failover tests; real resource-level ACLs; network egress and MCP transport binding; independent audit retention and signed checkpoints; load and failure injection under explicit SLOs; a rollback and reconciliation exercise; and an independent reviewer with written authorization and a scope. No live target is included or contacted by this repository.

## Methodological references

- [AgentDojo](https://arxiv.org/abs/2406.13352): model-agent security and utility in interactive environments.
- [InjecAgent](https://arxiv.org/abs/2403.02691): indirect prompt injection for tool-integrated agents.
- [AgentHarm](https://arxiv.org/abs/2410.09024): agent misuse evaluation.

These are complementary external benchmarks; this local control-plane harness is not a reproduction of their published results. A separate model-backed experiment with a defined model version, tools, datasets, scoring and authorization is needed for comparative AI red-team claims.

The developer-authored adversarial tests do not constitute an independent penetration test. An external assessment must separately report scope, findings, reproduction evidence, severity, remediation and retest.
