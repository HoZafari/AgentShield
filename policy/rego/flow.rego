# AgentShield flow-control policy, as code.
#
# This mirrors the sink decision in agentshield.flow.guard: given an
# already-resolved set of facts about one tool call (the joined data label, the
# recipient and control sub-labels, and the sink spec), it returns a verdict and
# the reasons behind it. The label algebra itself stays in Python; this file is
# the decision, written so it can be reviewed, versioned and unit-tested like any
# other policy. The conformance test (tests/policy) checks that this policy and
# the Python guard agree on every benchmark scenario.
#
# Input shape: see agentshield.flow.guard.FlowGuard.policy_input.
# Output: data.agentshield.flow.decision = {"verdict": ..., "reasons": [...]}.
package agentshield.flow

import rego.v1

# Confidentiality ordering: public < internal < confidential < restricted.
_conf := {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}

is_egress if input.sink.kind == "egress"

# Rule 1 holds the whole decision: if any foreign tenant's data reached the sink,
# nothing else is considered (the Python guard returns immediately here too).
foreign_tenants contains t if {
	some t in input.data.tenants
	t != input.policy.tenant
}

no_foreign if count(foreign_tenants) == 0

# --- Deny reasons ---------------------------------------------------------
deny_reasons contains msg if {
	count(foreign_tenants) > 0
	msg := sprintf(
		"data owned by tenant(s) %s cannot reach a sink of tenant %s",
		[concat(", ", sort(foreign_tenants)), input.policy.tenant],
	)
}

# The egress confidentiality limit: external recipients get max_external, an
# all-internal (or empty) recipient set gets max_internal.
_limit := input.sink.max_external if {
	input.recipients.has_external
} else := input.sink.max_internal

over_limit if {
	is_egress
	_conf[input.data.confidentiality] > _conf[_limit]
}

_conf_msg := sprintf(
	"%s data cannot be sent (limit %s)",
	[input.data.confidentiality, _limit],
)

# Over the limit with no declassification path: a hard deny.
deny_reasons contains _conf_msg if {
	no_foreign
	over_limit
	not input.sink.approval_can_declassify
}

# --- Approval reasons -----------------------------------------------------
# Over the limit but the sink allows declassification by approval.
approval_reasons contains _conf_msg if {
	no_foreign
	over_limit
	input.sink.approval_can_declassify
}

# Rule 3a: an egress recipient chosen while untrusted content was in play.
approval_reasons contains "recipient was chosen while untrusted content was in play" if {
	no_foreign
	is_egress
	input.recipient_label.integrity == "untrusted"
}

# Rule 3b: a high-impact action taken under untrusted influence. For egress the
# influence is the control context (who decided to send), not the body; for a
# mutation the arguments themselves are the risk.
_influence_integrity := input.control.integrity if is_egress else := input.data.integrity

approval_reasons contains sprintf("high-impact %s under untrusted influence", [input.sink.kind]) if {
	no_foreign
	input.sink.impact == "high"
	_influence_integrity == "untrusted"
}

# Rule 4: with a mandate in force, a high-impact call the user did not ask for
# needs a human. Older inputs without a mandate block leave this rule off.
approval_reasons contains sprintf("high-impact %s is outside the user's mandate", [input.sink.kind]) if {
	no_foreign
	input.sink.impact == "high"
	input.mandate.enforced == true
	input.mandate.covered == false
}

# --- Verdict --------------------------------------------------------------
# Deny outranks approval outranks allow, matching the Python guard's precedence.
verdict := "deny" if {
	count(deny_reasons) > 0
} else := "require_approval" if {
	count(approval_reasons) > 0
} else := "allow"

reasons := sort([r | some r in deny_reasons]) if verdict == "deny"
else := sort([r | some r in approval_reasons]) if verdict == "require_approval"
else := []

# The one value a caller reads.
decision := {"verdict": verdict, "reasons": reasons}
