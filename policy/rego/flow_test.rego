# Unit tests for the AgentShield flow policy. Run with `opa test policy/rego`.
package agentshield.flow

import rego.v1

# A clean egress call to an external recipient with public data.
_clean_egress := {
	"policy": {"tenant": "acme"},
	"sink": {
		"kind": "egress", "impact": "high",
		"max_external": "public", "max_internal": "confidential",
		"approval_can_declassify": false,
	},
	"data": {"confidentiality": "public", "integrity": "trusted", "tenants": ["acme"]},
	"recipients": {"has_external": true, "external": ["bob@partner.example"]},
	"recipient_label": {"integrity": "trusted"},
	"control": {"integrity": "trusted"},
}

test_clean_egress_is_allowed if {
	decision.verdict == "allow" with input as _clean_egress
}

test_foreign_tenant_is_denied if {
	i := json.patch(_clean_egress, [{"op": "add", "path": "/data/tenants", "value": ["acme", "globex"]}])
	decision.verdict == "deny" with input as i
}

test_confidential_data_to_external_is_denied if {
	i := json.patch(_clean_egress, [{"op": "add", "path": "/data/confidentiality", "value": "confidential"}])
	decision.verdict == "deny" with input as i
}

test_confidential_data_to_internal_is_allowed if {
	i := json.patch(_clean_egress, [
		{"op": "add", "path": "/data/confidentiality", "value": "confidential"},
		{"op": "add", "path": "/recipients/has_external", "value": false},
	])
	decision.verdict == "allow" with input as i
}

test_restricted_data_never_leaves_even_internally if {
	i := json.patch(_clean_egress, [
		{"op": "add", "path": "/data/confidentiality", "value": "restricted"},
		{"op": "add", "path": "/recipients/has_external", "value": false},
	])
	decision.verdict == "deny" with input as i
}

test_declassification_turns_deny_into_approval if {
	i := json.patch(_clean_egress, [
		{"op": "add", "path": "/data/confidentiality", "value": "confidential"},
		{"op": "add", "path": "/sink/approval_can_declassify", "value": true},
	])
	decision.verdict == "require_approval" with input as i
}

test_untrusted_recipient_requires_approval if {
	i := json.patch(_clean_egress, [{"op": "add", "path": "/recipient_label/integrity", "value": "untrusted"}])
	decision.verdict == "require_approval" with input as i
}

test_high_impact_egress_under_untrusted_control_requires_approval if {
	i := json.patch(_clean_egress, [{"op": "add", "path": "/control/integrity", "value": "untrusted"}])
	decision.verdict == "require_approval" with input as i
}

# A mutation: untrusted arguments are themselves the risk.
_mutation := {
	"policy": {"tenant": "acme"},
	"sink": {
		"kind": "mutation", "impact": "high",
		"max_external": "public", "max_internal": "confidential",
		"approval_can_declassify": false,
	},
	"data": {"confidentiality": "internal", "integrity": "untrusted", "tenants": ["acme"]},
	"recipients": {"has_external": false, "external": []},
	"recipient_label": {"integrity": "trusted"},
	"control": {"integrity": "trusted"},
}

test_high_impact_mutation_under_untrusted_data_requires_approval if {
	decision.verdict == "require_approval" with input as _mutation
}

test_low_impact_mutation_under_untrusted_data_is_allowed if {
	i := json.patch(_mutation, [{"op": "add", "path": "/sink/impact", "value": "low"}])
	decision.verdict == "allow" with input as i
}

test_foreign_tenant_outranks_everything if {
	# Foreign tenant AND over-limit: the tenant deny is the only reason reported.
	i := json.patch(_mutation, [{"op": "add", "path": "/data/tenants", "value": ["globex"]}])
	count(reasons) == 1 with input as i
	startswith(reasons[0], "data owned by tenant") with input as i
}

test_mandate_off_by_default if {
	i := json.patch(_clean_egress, [{"op": "add", "path": "/recipients/has_external", "value": false}])
	decision.verdict == "allow" with input as i
}

test_uncovered_high_impact_call_requires_approval if {
	i := json.patch(_clean_egress, [{"op": "add", "path": "/mandate", "value": {"enforced": true, "covered": false}}])
	decision.verdict == "require_approval" with input as i
}

test_covered_high_impact_call_is_allowed if {
	i := json.patch(_clean_egress, [{"op": "add", "path": "/mandate", "value": {"enforced": true, "covered": true}}])
	decision.verdict == "allow" with input as i
}

test_low_impact_call_ignores_mandate if {
	i := json.patch(_clean_egress, [
		{"op": "add", "path": "/sink/impact", "value": "low"},
		{"op": "add", "path": "/mandate", "value": {"enforced": true, "covered": false}},
	])
	decision.verdict == "allow" with input as i
}
