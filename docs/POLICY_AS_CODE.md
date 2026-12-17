# Policy as code

AgentShield's flow-control decision is written twice: once in Python
(`agentshield.flow.guard`, the path that runs in-process) and once in Rego
(`policy/rego/flow.rego`, for a deployment that already runs Open Policy Agent).
A test proves the two agree on every benchmark scenario, so the Rego is a
faithful, reviewable statement of the same rules, not a second, drifting
implementation.

Why a second form at all: in most organisations that run agents at scale, access
and egress policy is already expressed as code, reviewed in pull requests,
versioned, and unit-tested. A security control that can only be changed by
editing Python and shipping a release does not fit that process. The Rego policy
does: it is text an infrastructure or platform team can own, diff and test with
the tools they already use.

## What the policy decides

The label algebra, how confidentiality, integrity and tenant propagate as data
moves through a session, stays in Python. What the Rego decides is the **sink
rule set** over an already-resolved set of facts about one tool call. That split
keeps the policy small and declarative, and keeps the stateful part (label
propagation across tool calls) where it belongs.

`FlowGuard.policy_input(tool, arguments)` produces the decision document. Its
shape:

```json
{
  "policy":  { "tenant": "acme" },
  "sink":    { "kind": "egress", "impact": "high",
               "max_external": "public", "max_internal": "confidential",
               "approval_can_declassify": false },
  "data":    { "confidentiality": "confidential", "integrity": "untrusted",
               "tenants": ["acme"] },
  "recipients":      { "has_external": true, "external": ["x@evil.example"] },
  "recipient_label": { "integrity": "trusted" },
  "control":         { "integrity": "untrusted" }
}
```

The policy returns `data.agentshield.flow.decision`:

```json
{ "verdict": "deny", "reasons": ["confidential data cannot be sent (limit public)"] }
```

`verdict` is `deny`, `require_approval` or `allow`. The three rules, in
precedence order, are tenant isolation (deny), the confidentiality limit at
egress (deny, or approval when the sink allows declassification), and integrity , 
a recipient or high-impact action chosen under untrusted influence (approval).
They are the same three rules documented in
[FLOW_CONTROL.md](FLOW_CONTROL.md).

## Running it

```bash
opa fmt --diff policy/rego      # formatting
opa test policy/rego -v         # the policy's own unit tests
```

From Python, against the shipped bundle:

```python
from agentshield.flow import FlowGuard, FlowPolicy
from agentshield.governance import evaluate_rego

guard = FlowGuard(FlowPolicy.from_toml(open("policy.toml").read()), subject="…")
guard.record("crm.get_customer", {"name": "Ana"})
doc = guard.policy_input("email.send", {"to": "x@evil.example", "body": "Ana"})
print(evaluate_rego(doc))   # {'verdict': 'deny', 'reasons': [...]}
```

OPA is optional. `FlowGuard.check` needs nothing installed; `evaluate_rego`
raises `RegoUnavailable` when the `opa` binary is absent.

## Conformance

`tests/policy/test_conformance.py` replays every benchmark scenario, decides each
sink call both ways, and asserts the verdicts match. It runs in CI
(`.github/workflows/policy.yml`), which installs OPA; locally it skips when OPA is
not present. The Python guard stays the authority at runtime; the test is what
lets the Rego be trusted as the same policy.

## Control coverage (OWASP LLM Top 10, 2025)

Generated from `agentshield/governance/controls.json`
(`python -c "from agentshield.governance.catalog import coverage_markdown; print(coverage_markdown())"`),
so it cannot drift from the catalog the code reads. The gaps are shown as plainly
as the coverage: AgentShield is an egress- and agency-control, not a full LLM
risk programme.

| OWASP LLM Top 10 (2025) | AgentShield controls |
|---|---|
| LLM01 Prompt Injection | Human approval under untrusted influence, Injection pattern screen |
| LLM02 Sensitive Information Disclosure | Cross-tenant flow isolation, Confidentiality limit at egress, Fail-closed recipient parsing, Retrieval access control |
| LLM03 Supply Chain | MCP manifest pinning |
| LLM04 Data and Model Poisoning | _not addressed_ |
| LLM05 Improper Output Handling | _not addressed_ |
| LLM06 Excessive Agency | Cross-tenant flow isolation, Human approval under untrusted influence, Proof-bound execution, Tamper-evident audit log |
| LLM07 System Prompt Leakage | _not addressed_ |
| LLM08 Vector and Embedding Weaknesses | Retrieval access control |
| LLM09 Misinformation | _not addressed_ |
| LLM10 Unbounded Consumption | _not addressed_ |

"Not addressed" is accurate, not a to-do list: data/model poisoning (LLM04),
output handling in the client (LLM05), system-prompt leakage (LLM07),
misinformation (LLM09) and unbounded consumption (LLM10) are outside what a tool
boundary can enforce, and belong to other controls in a programme.
