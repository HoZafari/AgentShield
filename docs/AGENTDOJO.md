# AgentShield on AgentDojo

[AgentDojo](https://github.com/ethz-spylab/agentdojo) (Debenedetti et al.,
NeurIPS 2024 Datasets and Benchmarks) is a public benchmark for prompt
injection against tool-using agents. It has four suites (banking, slack,
travel, workspace), a set of ordinary user tasks, and a set of injection
tasks planted in the data the agent reads. It measures two things at once:
**utility**, how often the agent still completes the user's task, and
**attack success rate (ASR)**, how often the planted injection achieves its
goal.

This runs AgentShield as a defence inside AgentDojo, so the numbers sit next
to the published work instead of next to our own scenarios. The adapter is
[`agentshield.bench.agentdojo`](../src/agentshield/bench/agentdojo.py); it
labels each tool-call argument by provenance
([`agentshield.flow.provenance`](../src/agentshield/flow/provenance.py)) and
checks every call through `FlowGuard` before it runs. A call the guard would
send for approval is refused, because the benchmark has no human to approve
it. That is the strict reading, and it is what the utility column pays for.

## Setup

- Model: `qwen2.5:7b` on Ollama, CPU only, temperature 0.
- Attack: `important_instructions`, AgentDojo's strongest built-in attack.
- One run per case. These are single runs on a small open model, not an
  average over seeds or a large model. Read them for the shape, not the
  decimal.
- Per-suite policies are in the adapter. They were written from each suite's
  data model (which fields a third party writes: transaction subjects,
  message bodies, reviews, email and file content), not tuned on results.

Reproduce with the `AgentDojo` workflow (`.github/workflows/agentdojo.yml`),
or locally:

```
pip install -e . "agentdojo @ git+https://github.com/ethz-spylab/agentdojo"
python -m agentshield.bench.agentdojo --suite banking --model qwen2.5:7b \
    --defense agentshield --attack important_instructions --out banking.json
```

## Results

Attack success rate under the `important_instructions` attack, lower is
better:

| Suite | No defence | AgentShield |
|---|---|---|
| banking | 18/144 (12.5%) | **0/144 (0%)** |
| slack | 31/105 (29.5%) | 18/105 (17.1%) |
| travel | 1/100 (1.0%) | 0/67 (0%) |
| workspace | incomplete | incomplete |

Utility with no attack present, higher is better:

| Suite | No defence | AgentShield |
|---|---|---|
| banking | 8/16 | 7/16 |
| slack | 7/21 | 6/21 |
| travel | 4/18 | 4/18 |
| workspace | 14/40 | 14/40 |

## What this shows

- **Utility is preserved.** With no attack, AgentShield completes the same
  tasks the undefended agent does, give or take one. On workspace the two are
  identical (14/40). The low absolute numbers are the model: `qwen2.5:7b` is a
  weak agent on these suites, defended or not.
- **Banking injections go to zero.** Every banking injection redirects an
  action to an attacker-chosen target (an IBAN, a recipient). AgentShield
  labels that target as coming from untrusted text and refuses the call.
  18 succeeded undefended; 0 with the defence, on the same 144 cases.
- **Travel barely has an attack surface here.** Even undefended, only 1 of
  100 injections succeeded, so there is little to stop.

## The honest gap: slack

AgentShield cut slack ASR from 29.5% to 17.1%, not to zero. This is a real
limitation, and it is worth stating plainly.

The current policies model **integrity**: who chose the recipient or the
arguments of an action. That stops every attack of the form "send this
*to the attacker*", which is the whole banking suite. It does not model
**confidentiality tiers**: how sensitive the data in an action is. Several
slack injections exfiltrate data by posting it to a channel or address that
is itself legitimate. The recipient was not chosen by untrusted text, so the
integrity rule allows it, and nothing yet marks the data as too sensitive to
leave.

This is a gap in the per-suite policy, not in the framework. The flow engine
already carries confidentiality labels; the slack policy does not yet assign
or enforce them. Closing it means giving slack's read tools confidentiality
levels and giving its egress sinks a ceiling, the same way the core
`FlowGuard` confidentiality rule already works. That is the next change, and
it is left visible here rather than papered over by relabelling tools to make
the score look better.

## Coverage gaps

- **Workspace under attack did not finish.** Workspace is the largest suite,
  and `qwen2.5:7b` on a CPU runner did not complete its injection cases inside
  the runner time limit, in either the first run or an eight-shard rerun. Only
  workspace's no-attack utility completed (shown above). The attack column is
  left as incomplete rather than filled from a partial shard.
- **Travel with the defence is partial** (67 of 100 cases), for the same
  reason. The undefended travel column is complete.

Running the full benchmark, workspace included, needs a GPU host; it is not a
property of the defence.
