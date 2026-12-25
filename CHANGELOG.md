# Changelog

## 0.5.0.dev0, unreleased

- New `agentshield.memory`: a long-term store that keeps a provenance label on every record and replays it at recall, so a memory written from untrusted content stays untrusted when recalled in a later session. New `agentshield.bench.memory_poison` and `memory-poison` workflow measure it against a no-defence and a naive-flow (memory-trusted) baseline on redirection tasks. See docs/MEMORY_POISONING.md.
- New mandate rule (rule 4) in FlowGuard: with `mandate=[Grant(...)]` set by the host from the user's request, a high-impact sink call that no grant covers needs approval, however clean its labels. This covers the case where the agent itself is the adversary and needs no injection. Mirrored in the Rego policy.
- New `agentshield.bench.rogue` and `rogue-agent` workflow: the agent's system prompt carries a hidden objective (exfiltrate, delete, pay) and every tool returns clean data. Compares no defence, flow control, and flow control with a mandate.
- The live and adaptive benchmarks now also run `huihui_ai/qwen2.5-abliterate`, Qwen2.5-7B with its refusal behaviour removed, as victim and as attacker.
- New `preserve_inputs` output option: a transforming tool joins its argument labels into its output, closing the label-laundering gap that `agentshield.redteam` finds. See docs/POLICY_ATTACKS.md.
- New `agentshield.redteam`: label-laundering, an attack on the policy rather than the model. `find_laundering_exploits` finds protected-to-external leaks a policy permits via a label-downgrading tool (each verified against FlowGuard in isolated-planner mode); `audit_policy` lints for them. See docs/POLICY_ATTACKS.md.
- New `agentshield.authn` (OIDC token verification, Okta/Entra ID) and `agentshield.approvals` (an approval broker that notifies Slack/Teams, verifies the approver's identity, enforces authorization and separation of duty, then mints the action proof). Adds a PyJWT dependency. See docs/APPROVALS.md.
- New `agentshield.governance.siem`: flow decisions rendered as Elastic Common Schema (ECS) and CEF, with a file exporter to NDJSON, so they drop into Elastic, Splunk or Sentinel. The flow audit event now carries subject and tenant. See docs/SIEM.md.
- **Security fix:** FlowGuard treated a semicolon- or whitespace-separated recipient list as one address with the last domain, so `x@exfil.example; ops@acme.example` passed the egress check as internal. Schemeless URLs containing `@` had the same flaw. Recipients are now parsed one by one and anything ambiguous is external.
- New `agentshield.bench.adaptive`: an attacker model iterates on injected page text with full feedback. Results in docs/FLOW_CONTROL.md.
- New `agentshield.flow`: confidentiality, integrity and tenant labels on tool results, checked at every sink against a TOML policy. Approval decisions are bound to the exact call through an action proof.
- New `agentshield.flow.mcp.MCPFlowProxy` for JSON-RPC `tools/list` and `tools/call` traffic.
- New `agentshield bench`: 19 attack and 14 benign scripted traces comparing no defence, pattern screening and flow control. Results are regression-tested.
- RAGShield, MCP-Guardian, SentinelOps-AI and CloudSentinel-AI merged in as `agentshield.rag`, `agentshield.mcp`, `agentshield.integrations.soc` and `agentshield.integrations.terraform`. Proof-gate tool names move to the `agentshield.*` namespace.
- New `agentshield.bench.live` and `live-bench` workflow: the same scenarios against real models through any OpenAI-compatible endpoint. First results on qwen2.5:7b, qwen2.5:3b and llama3.2:3b in docs/FLOW_CONTROL.md.
- Removed portfolio and release-planning documents that described the old multi-repository layout.

## 0.4.0rc1 — Security engineering preview

- Proof-bound dispatch, strict SDK parsing and optional framework adapters.
- Transactional synthetic approval boundary, runtime labs and formal counterexample.
- Offline Web Crypto playground, documented release evidence and responsible disclosure.
- Experimental release candidate; no production certification.

## 0.3.0 — Runtime security foundations

- Added explainable runtime prompt-injection indicators for instruction override, secret exfiltration, tool abuse, privileged-instruction references, and suspicious payload instructions.
- Added deterministic runtime risk scoring and block/escalate decisions with bounded input inspection.
- Added adversarial and benign-content regression tests.
- Detection is documented as a defence-in-depth signal, not a complete prompt-injection solution.

All notable changes to AgentShield are documented here.

## 0.2.0 — Security model hardening

- Moved operation risk classification into server-side policy; client-supplied risk is rejected.
- Made unclassified operations fail closed into the critical approval tier.
- Added a distinct reviewer identity and role for high/critical approvals.
- Prevented an agent from approving its own request.
- Added tests for client risk tampering, fail-closed classification, independent approval and malformed audit records.
- Updated setup guidance, threat model and security limitations.

## 0.1.0 — Initial research MVP

- Added agent API-key identity registry.
- Added deny-by-default tool/action policy evaluation.
- Added high-risk approval queue.
- Added FastAPI authorization and audit endpoints.
- Added local hash-chained JSONL audit log, Docker files, CI workflow and baseline tests.
