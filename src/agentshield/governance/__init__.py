"""Policy-as-code for AgentShield.

Two things live here:

* :mod:`agentshield.governance.rego` evaluates the flow-control decision through an
  Open Policy Agent (OPA) Rego policy, so the rule set can be reviewed,
  versioned and unit-tested like any other policy. The policy file is
  ``policy/rego/flow.rego`` at the repository root.
* :mod:`agentshield.governance.catalog` maps each AgentShield control to the OWASP
  LLM Top 10, for the coverage tables an assurance or compliance reviewer asks
  for.
* :mod:`agentshield.governance.siem` renders audit events in ECS and CEF, so flow
  decisions land in Elastic, Splunk or Sentinel in a shape those tools already
  understand.
"""
from agentshield.governance.catalog import Control, load_catalog, owasp_coverage
from agentshield.governance.rego import RegoUnavailable, evaluate_rego, opa_path
from agentshield.governance.siem import to_cef, to_ecs

__all__ = [
    "Control", "RegoUnavailable", "evaluate_rego", "load_catalog", "opa_path",
    "owasp_coverage", "to_cef", "to_ecs",
]
