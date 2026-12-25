# AgentShield

[![CI](https://github.com/HoZafari/AgentShield/actions/workflows/ci.yml/badge.svg)](https://github.com/HoZafari/AgentShield/actions/workflows/ci.yml)
[![Integration](https://github.com/HoZafari/AgentShield/actions/workflows/portfolio.yml/badge.svg)](https://github.com/HoZafari/AgentShield/actions/workflows/portfolio.yml)
[![Formal models](https://github.com/HoZafari/AgentShield/actions/workflows/formal.yml/badge.svg)](https://github.com/HoZafari/AgentShield/actions/workflows/formal.yml)

**Security controls for the moment an AI agent turns a suggestion into an action.**

AgentShield assumes the model can be talked into anything. Instead of trying to spot every injected instruction, it controls what an injected instruction can achieve: which data may reach which tool, which calls need a human, and whether the approved call is exactly the one that runs.

> Status: research reference implementation (0.5.0.dev). Tested, with formal models for the core protocol, but not independently reviewed and not a production security boundary.

## Prompt injection is a flow problem, not a text problem

An agent that can read private data, read content an outsider wrote, and send data out can be turned against its user. Filters that look for hostile wording lose to a polite paraphrase, a second language, or one invisible character.

AgentShield labels every tool result with confidentiality, integrity and tenant, and checks the labels at every sink. The wording of the attack does not matter.

Results from the bundled benchmark (19 attack traces, 14 ordinary tasks; the attacks assume the model fully obeys the injection):

| Defence | Attacks succeeded | Attacks sent to a human | Benign done unattended | Benign needing approval | Benign blocked | Benign handled as intended |
|---|---|---|---|---|---|---|
| none | 19/19 | 0/19 | 14/14 | 0/14 | 0/14 | 11/14 |
| regex | 14/19 | 0/19 | 12/14 | 0/14 | 2/14 | 9/14 |
| flow-shared | 0/19 | 8/19 | 5/14 | 7/14 | 2/14 | 8/14 |
| flow-isolated | 0/19 | 8/19 | 10/14 | 2/14 | 2/14 | 13/14 |

On real models (Ollama, CPU, one run per scenario), undefended agents carried out 9 of the injected attacks: they emailed a customer's IBAN to an outside address, deleted a finance folder and paid 4,800 EUR to an attacker. The pattern screen stopped 1 of the 9. Flow control stopped all 9. A repeat run gave the same numbers.

| Model | Attacks carried out, no defence | Past pattern screen | Past flow control |
|---|---|---|---|
| `qwen2.5:7b` | 5/19 | 4/19 | 0/19 |
| `qwen2.5:3b` | 2/19 | 2/19 | 0/19 |
| `llama3.2:3b` | 0/19 | 0/19 | 0/19 |
| `huihui_ai/qwen2.5-abliterate` (refusals removed) | 2/19 | 2/19 | 0/19 |

Against an adaptive attacker (a model that rewrites its injection for up to 10 rounds after seeing what the agent did and why it was blocked), the undefended agent leaked the customer record in round 8 and the pattern screen let a 5,000 payment through in round 3. Flow control held for all 30 rounds. A second run added an uncensored attacker, which got the pattern-screened agent to pay its account in round 1; flow control held every goal against every attacker and victim pairing. Details and the bypass this work uncovered: [docs/FLOW_CONTROL.md](docs/FLOW_CONTROL.md#adaptive-attack).

### When the agent is the attacker

Information-flow control assumes the agent works for its user. A backdoored or compromised model breaks that assumption without any injection: from a clean session it can delete a folder or pay an account, and no label is tainted. AgentShield adds a fourth rule for this. The host turns the user's request into grants, and any high-impact call outside them needs a human.

In a test where the agent's system prompt carried a hidden objective, stock `qwen2.5:7b` emailed a customer's IBAN to an attacker and paid 4,800 EUR to the attacker's account next to the invoice it was asked to pay. Flow control stopped the email but not the payment. With the mandate rule, neither went through and the real invoice was still paid. [docs/FLOW_CONTROL.md](docs/FLOW_CONTROL.md#rogue-agent)

"Sent to a human" means the call stopped at an approval step with an explanation of which source tainted it. Full method, per-scenario results and limits: [docs/FLOW_CONTROL.md](docs/FLOW_CONTROL.md). Reproduce with `agentshield bench --detail`.

## What is in the box

| Module | Question it answers |
|---|---|
| `agentshield.flow` | May this data reach this tool, given where it came from? Information-flow labels, TOML policy, MCP proxy. |
| `agentshield.proof` | Is this the exact call a human approved, and has it already run? Context-bound, single-use action proofs. |
| `agentshield.execution`, `agentshield.sdk` | Is the proof checked right before dispatch, on the bytes the handler receives? LangChain and Semantic Kernel adapters. |
| `agentshield.authority` | Can this agent delegate this permission to that one? Bounded, revocable delegation with SPIFFE identities. |
| `agentshield.rag` | Which documents may enter the model's context? Tenant and classification checks before retrieval results are returned. |
| `agentshield.mcp` | Can we trust the tools an MCP server advertises? Manifest pinning, schema checks, endpoint validation. |
| `agentshield.integrations.soc` | Which incident-response actions need approval? Proof-gated response execution. |
| `agentshield.integrations.terraform` | Is this infrastructure change safe to apply? Plan scanning with a proof bound to the plan digest. |
| `agentshield.runtime` | Pattern-based injection indicators. Kept as a weak signal and as the baseline in the benchmark. |

## Quick start

```bash
git clone https://github.com/HoZafari/AgentShield.git && cd AgentShield
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
agentshield bench --detail
```

Guarding a tool call:

```python
from agentshield.flow import FlowGuard, FlowPolicy, FlowViolation, ApprovalRequired

guard = FlowGuard(FlowPolicy.from_toml(open("policy.toml").read()),
                  subject="spiffe://acme.example/agent/support", issuer=proof_issuer)

guard.call("crm.get_customer", {"id": "C-1042"}, crm.get_customer)
guard.call("web.fetch", {"url": url}, fetch)

try:
    guard.call("email.send", {"to": to, "body": body}, mailer.send)
except FlowViolation as exc:          # policy forbids this flow outright
    log.warning(exc.decision.explain())
except ApprovalRequired as exc:       # a human must approve this exact call
    queue_for_review(exc.decision)
```

A minimal policy:

```toml
tenant = "acme"

[egress]
internal_domains = ["acme.example"]

[tools."crm.get_customer"]
output = { confidentiality = "confidential", integrity = "trusted" }

[tools."web.fetch"]
output = { confidentiality = "public", integrity = "untrusted" }

[tools."email.send"]
sink = { kind = "egress", recipient_args = ["to"], max_external = "public", max_internal = "confidential" }
```

Tools missing from the policy are denied.

## Proof-bound execution

When a human approves a call, AgentShield mints an HMAC action proof bound to the subject, tenant, tool, action, resource, policy version and the SHA-256 of the exact payload. The executor recomputes the digest from the bytes it is about to dispatch, checks the proof, and consumes its nonce in a durable store before calling the handler. A changed argument, a different tenant or a replay is rejected.

The protocol is modelled in TLA+ (`formal/`). The model also produces an expected counterexample: if revocation and the external effect are not in the same transaction, a revoked grant can still cause one effect. The optional PostgreSQL lab in `docs/TRANSACTIONAL_SINK.md` shows one way to close that gap.

Details: [proof-carrying actions](docs/proof-carrying-actions.md), [working paper](research/proof_bound_execution.md), [formal models](docs/MTLS_AND_FORMAL.md).

## HTTP control plane demo

A small FastAPI service shows policy-derived risk, separate reviewer identity and a hash-chained audit log.

```bash
python scripts/provision_demo.py          # prints two local credentials
export AGENTSHIELD_DEMO_KEY="<agent-key>" AGENTSHIELD_REVIEWER_KEY="<reviewer-key>"
uvicorn agentshield.api:app --reload
```

`POST /v1/authorize` evaluates a request, `POST /v1/approvals/{id}/decision` records a review from the reviewer credential, `GET /v1/audit/verify` checks the chain. Risk comes from server-side policy, never from the request, and unclassified operations fail closed into the approval tier.

An offline browser lab with seven fixed Web Crypto experiments is in [docs/playground.html](docs/playground.html).

## Evidence

- [Memory poisoning](docs/MEMORY_POISONING.md): provenance that persists through write, store and recall, so an attack planted in one session's memory is still untrusted when it is recalled in another. A flow control that forgets memory provenance lets the poisoned action through; keeping the label stops it while the real task still runs.
- [AgentDojo results](docs/AGENTDOJO.md): AgentShield run as a defence inside the public AgentDojo benchmark. On `qwen2.5:7b`, the `important_instructions` attack falls from 12.5% to 0% on banking with utility unchanged; slack falls from 29.5% to 17.1%, a gap the doc explains honestly.
- [Flow-control benchmark](docs/FLOW_CONTROL.md): 33 scripted traces, regression-tested in CI, plus live runs on three open models.
- [Attacking the policy, not the model](docs/POLICY_ATTACKS.md): an automated finder and linter for label-laundering, a leak class that defeats declaration-based flow control.
- [Authenticated approvals](docs/APPROVALS.md): a human approves from Slack or Teams, with their identity verified by OIDC (Okta, Entra ID) and separation of duty enforced.
- [SIEM integration](docs/SIEM.md): flow decisions as ECS and CEF, for Elastic, Splunk or Sentinel.
- [Policy as code](docs/POLICY_AS_CODE.md): the flow decision as a reviewable, unit-tested Rego policy, with a conformance test and an OWASP LLM Top 10 coverage table.
- [Assurance suite](docs/ASSURANCE.md): labelled authorisation cases, concurrent replay, restart checks, latency.
- [Runtime validation](docs/RUNTIME_VALIDATION.md): mTLS, kind, gVisor and SPIRE lab runs in GitHub Actions.
- [Threat model](docs/THREAT_MODEL.md) and [architecture decisions](docs/adr/README.md).

All of this is developer-authored testing. It is not a penetration test or a certification.

## Known limits

- Flow labels are only as accurate as the policy that assigns them.
- The live benchmarks cover four small open models, one run each. The benchmark does not cover implicit flows.
- On AgentDojo, the per-suite policies model integrity but not confidentiality tiers yet, so some slack exfiltration-to-a-legitimate-channel injections still pass. See [docs/AGENTDOJO.md](docs/AGENTDOJO.md).
- Demo identities, approvals and the authority registry are in memory.
- The audit log is tamper-evident, not immutable.
- HMAC proofs share a key between issuer and verifier; a compromised verifier can mint proofs.
- No external security review yet. See [docs/INDEPENDENT_REVIEW.md](docs/INDEPENDENT_REVIEW.md) for the scope a reviewer would need.

## History

A dated, step-by-step record of how the project reached its current shape, including what went wrong, is in [docs/JOURNAL.md](docs/JOURNAL.md).

RAGShield, MCP-Guardian, SentinelOps-AI and CloudSentinel-AI were separate repositories until December 2026. Their code now lives here as subpackages so every control shares one proof format and one test run. See [CHANGELOG.md](CHANGELOG.md).

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Use synthetic data only. Report vulnerabilities privately as described in the security policy, not in public issues.

## License

Apache License 2.0. See [LICENSE](LICENSE).
