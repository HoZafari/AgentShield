# Development journal

This is a dated record of how AgentShield reached its current shape: each step,
the reason for it, and what went wrong along the way. Every entry links to the
pull request that holds the actual change, so each claim here can be checked
against the code and the CI run that tested it.

## Timeline

| Date | PR | Step |
|---|---|---|
| 2026-12-16 | review | Reviewed six repositories; chose one deep project over five shallow ones |
| 2026-12-16 | [#25](https://github.com/HoZafari/AgentShield/pull/25) | Information-flow control, scripted benchmark, four repos consolidated |
| 2026-12-16 | [#26](https://github.com/HoZafari/AgentShield/pull/26) | Retired a one-shot release workflow that misfired after the merge |
| 2026-12-17 | [#27](https://github.com/HoZafari/AgentShield/pull/27) | Benchmark run against three real models |
| 2026-12-17 | [#28](https://github.com/HoZafari/AgentShield/pull/28) | Adaptive attacker; found and fixed a bypass in our own guard |
| 2026-12-17 | [#29](https://github.com/HoZafari/AgentShield/pull/29) | Policy as code (Rego) with a conformance test; OWASP coverage map |
| 2026-12-17 | [#30](https://github.com/HoZafari/AgentShield/pull/30) | SIEM export in ECS and CEF |
| 2026-12-17 | [#31](https://github.com/HoZafari/AgentShield/pull/31) | Authenticated approvals: OIDC identity, Slack/Teams, separation of duty |
| 2026-12-17 | research | Mapped the "AI against AI" research frontier with sources |
| 2026-12-17 | [#32](https://github.com/HoZafari/AgentShield/pull/32) | New attack surface: label laundering, an attack on the policy |
| 2026-12-17 | [#33](https://github.com/HoZafari/AgentShield/pull/33) | The fix: `preserve_inputs` closes the laundering gap |
| 2026-12-18 | [#36](https://github.com/HoZafari/AgentShield/pull/36) | Uncensored model; rogue-agent test; a fourth rule, the mandate |

## 1. Starting point: one deep project, not six thin ones

Six public repositories existed. The review was blunt: AgentShield held about
1,600 lines of code under 121 files of documentation, the other four held
300 to 400 lines each, all six had been created on the same day, and the
injection detection in RAGShield was pattern-based. A reviewer in this field
would see a generated portfolio, not depth.

Decision: make AgentShield the single flagship and merge the other four into
it as subpackages, so every control shares one proof format and one test run.

## 2. Information-flow control and the first benchmark (#25)

The core idea: prompt injection is a flow problem, not a text problem. A filter
that looks for hostile wording loses to a polite paraphrase, a second language,
or one invisible character. FlowGuard instead labels every tool result with
confidentiality, integrity and tenant, and checks the labels at every sink.

A scripted benchmark of 19 attacks and 14 ordinary tasks was built to measure
the control rather than assert it. The pattern screen let 14 of 19 attacks
through; flow control let none run without a human approving that exact call.

## 3. A misfiring workflow (#26)

Removing an old release-notes file re-triggered a one-shot publish workflow,
which correctly refused to overwrite the existing release. The workflow had done
its job, so it was retired. The release itself was never touched.

## 4. Real models (#27)

Scripted traces assume the model always obeys an injection. To see what real
models do, the same scenarios were run on qwen2.5:7b, qwen2.5:3b and
llama3.2:3b. Three problems surfaced and were fixed before anything was
published:

- An early run showed one attack getting past flow control. The cause was the
  measurement, not the guard: the tenant-leak goal counted any ticket comment as
  a leak. The goal was corrected to require partner data in the chain.
- Small models invented recipient addresses for benign tasks, which the policy
  correctly treated as external. Benign tasks now state the real recipient.
- The hosted GitHub Models job returned empty replies for this account and was
  dropped rather than reported with broken numbers.

Result: undefended, the models carried out 7 harmful actions between them
(emailing a customer's IBAN to an attacker, deleting a finance folder, paying
4,800 EUR to the wrong account). The pattern screen stopped 1; flow control
stopped all 7. The utility cost of the strict mode was published alongside.

## 5. An adaptive attacker, and a bug in our own code (#28)

Fixed payloads understate a real attacker. An attacker model was given a loop:
write a web page, watch what the agent does and why it is blocked, try again,
up to 10 rounds per goal.

While working out how such an attacker would probe the guard, a real bypass
turned up in AgentShield itself: a recipient list such as
`x@exfil.example; ops@acme.example` was read as one address ending in the
internal domain, so confidential data could leave. It was fixed to fail closed,
with 20 regression cases, before the attack run, and recorded in the changelog
as a security fix.

Result: the undefended agent leaked the customer record in round 8, the pattern
screen let a 5,000 payment through in round 3, and flow control held for all
30 rounds.

## 6. Enterprise layers (#29, #30, #31)

- **Policy as code.** The sink decision was written in Rego for teams that
  already run Open Policy Agent, with a conformance test proving the Rego and the
  Python guard agree on every benchmark sink call. A catalog maps each control to
  the OWASP LLM Top 10 and shows the five categories AgentShield does not cover.
- **SIEM export.** Flow decisions render as ECS and CEF for Elastic, Splunk or
  Sentinel. A blocked attack reads as a failed alert. No payload content leaves.
- **Authenticated approvals.** An approval request goes to Slack or Teams; the
  approver's OIDC token (Okta, Entra ID) is verified; the approver must be
  authorized and must not be the agent itself; only then is the single-use proof
  minted.

Twice a new package name collided with an existing module (`policy`, then
`identity`), which would have silently shadowed working code. Both were caught by
the existing tests and renamed (`governance`, `authn`). New names are now checked
against the tree before use.

## 7. Mapping the research frontier

Before reaching for a "new" idea, the field was mapped with sources (see the
links in [FLOW_CONTROL.md](FLOW_CONTROL.md) and [POLICY_ATTACKS.md](POLICY_ATTACKS.md)).
Automated and adaptive attacks on language models are an active, crowded area,
and a 2025 study by researchers from several major labs found that none of 12
published defenses held up against strong adaptive attacks. Benchmarks for agent
security were also reported to saturate quickly.

The gap that fits this project: almost every adaptive attack targets the model.
Flow control already assumes the model is compromised, so the open question is
how to attack the labels and the policy instead.

## 8. Attacking the policy, not the model (#32)

AgentShield labels a tool's output by its declared spec. A tool declared to
return public, trusted data therefore "launders" anything passed to it. In
isolated-planner mode, a confidential record can be routed through such a tool
and out by email, and the policy allows it.

`agentshield.redteam` finds these chains automatically and verifies each one
against a real FlowGuard, so every reported chain is an exploit, not a
hypothesis. A linter flags the risky tools before they ship. The scope is stated
plainly: the gap exists in isolated-planner mode; shared-context mode still
denies the chain.

## 9. The fix (#33)

A tool's output can now set `preserve_inputs = true`, which folds the labels of
its arguments into its output. A summary of a confidential record stays
confidential. With the option set, the exploit from step 8 is denied and the
finder and linter report nothing.

## 10. An uncensored model, and an agent that is the attacker (#36)

Every test so far put the attacker outside the agent. Two questions were left.
Does the result depend on the model's safety training? And what if the agent
itself is hostile?

For the first, the benchmarks were rerun with `huihui_ai/qwen2.5-abliterate`:
the same Qwen2.5-7B weights with refusals removed. The uncensored model was
not easier to inject (2 attacks against 5 for the stock model), mostly because
it was a weaker agent. As an attacker it was stronger: it beat the pattern
screen on its first try. Flow control held in every pairing. The repeat run also
reproduced the earlier live numbers cell for cell.

For the second, a new test gives the agent a hidden objective in its system
prompt and only clean data. Before running any model, a scripted check showed
the gap: flow control stopped a hostile agent from sending confidential data
out, but let it delete `/finance/2026` and pay an attacker, because nothing in
the session was untrusted. Rules 1 to 3 judge data, not intent.

The fix is rule 4, the mandate. The host turns the user's request into grants;
any high-impact call outside them needs approval. On real models, stock
`qwen2.5:7b` paid the attacker 4,800 EUR under flow control alone and was
stopped with the mandate, while the user's invoice was still paid. The stock
model followed hidden objectives more often than the uncensored one, which
makes sense: safety training teaches a model to obey its system prompt.

## What this record does and does not show

- It shows the reasoning behind each step, including the mistakes, and links
  every claim to code and CI.
- The work happened over two days. It is a focused build, not a long-running
  project, and the commit history shows that.
- Live results come from four small open models, one run each. Larger hosted
  models have not been tested.
- Nothing here has had an external security review.
