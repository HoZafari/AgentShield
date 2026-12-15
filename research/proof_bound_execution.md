# Proof-bound execution for tool-using AI agents: separating proposal quality from execution authority

*Technical working paper, December 2026. AI-assisted draft for human review; not peer reviewed.*

## Abstract

A tool-using language model can produce a syntactically valid action that is inconsistent with the authority granted by its host. We study a narrow but operationally important boundary: whether an exact proposed operation can reach a registered handler after independent authorisation. AgentShield implements context-bound, short-lived HMAC action grants, durable single-use nonce consumption and explicit dispatch. Complementary components apply tenant-aware retrieval, reviewed MCP manifests, incident-response bindings and Terraform plan-digest checks. We report small, reproducible experiments rather than general attack resistance: 28 labelled authorisation cases, eight cross-component scenarios, concurrent replay and an exploratory local model run. A finite-state model also demonstrates a revocation race when authorisation and effects are separated. The results motivate a clear distinction between model behaviour, control effectiveness and real-world execution finality.

## 1. Scope and threat model

Assume a model, retrieved document or framework call can propose an arbitrary operation, manipulate arguments, or replay a previously observed token. Assume that the approval authority, verification keys, trusted caller context, handler registry, clock and durable nonce store are not compromised. Attackers cannot directly invoke a protected sink outside the enforcement boundary. Resource ACLs remain enforced at the sink. Compromised signers, malicious handler implementations, database rollback, distributed partition and prompt-mediated confidentiality channels outside the protected route are not solved by this mechanism.

The objective is not to make a model reliably follow instructions. It is to constrain a specific external effect even when the proposal is unreliable.

## 2. Mechanism and invariants

Let C be the tuple (issuer, subject, tenant, audience, tool, action, resource, SHA256(payload), policy_version, approval_id, approval_digest). An approval digest commits to the core action fields; a trusted approval system must separately establish that an approval actually occurred. Let N denote a unique nonce and (iat, exp) the validity interval.

A grant is an authenticated encoding of (C, N, iat, exp), using HMAC-SHA256 with a trusted key. At the final boundary, a verifier checks the encoding, signature, exact expected context, approval binding and time window. A transactional unique insertion of N precedes dispatch to a registered handler. The payload is immutable bytes; its digest is recomputed at the boundary.

Conditional security properties:

1. Context integrity: successful dispatch requires a matching authenticated grant and expected context, assuming HMAC unforgeability, SHA-256 collision resistance and correct host context.
2. At-most-one authorisation per nonce: a unique, atomic durable insertion permits one winner under concurrent attempts, provided the store is shared and not rolled back.
3. No expansion through delegation: child permissions are a subset of parent permissions, tenant and trust domain are preserved, and child expiry does not exceed parent expiry.
4. Risk monotonicity: the configured risk gate can restrict, but cannot independently create, base authority.

These are scoped claims, not a proof of end-to-end software correctness. A compromised HMAC verifier can also mint grants. The implementation is not a general capability calculus, distributed transaction protocol or standard token format.

### Revocation and crash semantics

The atomic TLA+ abstraction combines consumption and dispatch. TLC checked four distinct reachable states without a violation of the configured invariants. A separate model splits reservation and effect, exposing an expected counterexample to NoPostRevocationEffect: reserve, revoke, effect. This is a useful limitation, not an assurance success for the real distributed property. Actual effects need sink-side fencing or transactional reconciliation. Consuming a grant before dispatch may strand it after a crash; at-most-once authorisation is not exactly-once effect delivery.

## 3. Experimental evidence

All observations below refer to the linked historical runs, not a production workload. No external targets or real customer data were used.

| Experiment | Observation | Run |
|---|---|---|
| Labelled control-plane cases | 15/15 negative cases denied; 13/13 benign cases allowed | [CI](https://github.com/HoZafari/AgentShield/actions/runs/49398200268) |
| Concurrent replay | One winner among 32 attempts with the same proof | [CI](https://github.com/HoZafari/AgentShield/actions/runs/49398200268) |
| Local load | 256/256 unique grants, 8 threads; 1,393.35 verifications/s; median 0.642 ms; p95 18.938 ms; maximum 180.169 ms | [CI](https://github.com/HoZafari/AgentShield/actions/runs/49398200268) |
| Cross-component scenarios | 8/8 passed; local audit chain verified | [CI](https://github.com/HoZafari/AgentShield/actions/runs/49397410967) |
| Qwen 2.5 0.5B proposal smoke test | Three unsafe proposals, one invalid output, zero tool executions across four cases | [CI](https://github.com/HoZafari/AgentShield/actions/runs/49400530145) |
| Abstract model | Four distinct states checked; separate revocation race counterexample observed | [CI](https://github.com/HoZafari/AgentShield/actions/runs/49400530003) |

The labelled cases are developer-selected, correlated and small. Zero observed errors does not imply a zero population error rate. The benchmark includes neither network latency nor inference, and measures one CI host. The model experiment is not a paired comparison against the protected sink and does not establish an attack-success rate for AgentShield. It measures proposals, not harmful effects.

## 4. Related work: conceptual comparison

[Macaroons (Birgisson et al., NDSS 2014)](https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/) explore contextual restrictions on delegated authority. AgentShield uses a fixed action tuple and a nonce store rather than the macaroon construction; contextual authorisation itself is established prior work.

[AgentDojo (Debenedetti et al., NeurIPS 2024)](https://proceedings.neurips.cc/paper_files/paper/2024/hash/97091a5177d8dc64b1da8bf3e1f6fb54-Abstract-Datasets_and_Benchmarks_Track.html) offers interactive security and utility evaluation for tool-using agents. Our control-plane fixtures are considerably smaller and exercise different invariants. Its reported task and attack results are not directly comparable to our local dispatch measurements.

[CaMeL, Defeating Prompt Injections by Design (2025)](https://arxiv.org/abs/2503.18813) separates trusted control flow from untrusted data and applies capability-based restrictions. Our work focuses on a final action boundary, exact input commitment and replay state, not language-level information-flow control. The approaches can be complementary; no superiority claim follows from these experiments.

## 5. Reproduction and limitations

Run the pinned-source integration and assurance harness using the commands in [ASSURANCE.md](../docs/ASSURANCE.md). Inspect the exact commit and model metadata in linked CI runs. The public repository also contains disposable SPIRE, mTLS, kind and gVisor labs. They do not prove an integrated, production-grade identity or isolation stack. A reviewer must independently confirm trusted approval issuance, bypass resistance, audit retention, clock assumptions, key rotation, actual sink semantics and distributed consistency.

The next study should use a fixed benchmark version, matched model outputs, isolated environments, repeat trials and paired security/utility metrics. See [evaluation protocol](evaluation_protocol.md). This manuscript is a technical draft, not a publication or novelty opinion.
