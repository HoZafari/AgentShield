import json
import pytest

from agentshield.integrations.terraform.scanner import TerraformPlanScanner
from agentshield.integrations.terraform.models import Severity


def plan(kind, after):
    return {"resource_changes": [{"address": "example.resource", "type": kind,
            "change": {"actions": ["create"], "after": after}}]}


def test_detects_wildcard_aws_iam_policy():
    p = plan("aws_iam_policy", {"policy": json.dumps({"Statement": [{"Action": "*", "Resource": "*"}]})})
    report = TerraformPlanScanner().scan(p)
    assert report.decision == "block"
    assert report.findings[0].severity == Severity.CRITICAL


def test_malformed_iam_policy_fails_closed():
    report = TerraformPlanScanner().scan(plan("aws_iam_policy", {"policy": "{broken"}))
    assert report.decision == "block"
    assert any(item.rule_id == "AWS-IAM-002" for item in report.findings)


def test_missing_iam_statement_fails_closed():
    report = TerraformPlanScanner().scan(plan("aws_iam_policy", {"policy": "{}"}))
    assert any(item.rule_id == "AWS-IAM-002" for item in report.findings)


def test_unknown_resource_type_requires_review():
    report = TerraformPlanScanner().scan(plan("aws_new_service_resource", {"setting": True}))
    assert report.decision == "review"
    assert any(item.rule_id == "TF-COVERAGE-001" for item in report.findings)


def test_malformed_resource_change_requires_review():
    report = TerraformPlanScanner().scan({"resource_changes": [None]})
    assert report.decision == "review"
    assert any(item.rule_id == "TF-INPUT-001" for item in report.findings)


def test_threshold_is_validated():
    with pytest.raises(ValueError):
        TerraformPlanScanner().scan({"resource_changes": []}, threshold=0)


def test_detects_public_ssh_security_group():
    report = TerraformPlanScanner().scan(plan("aws_security_group", {"ingress": [{"cidr_blocks": ["0.0.0.0/0"], "from_port": 22, "to_port": 22}]}))
    assert any(item.rule_id == "AWS-NET-001" for item in report.findings)


def test_detects_azure_public_blob_access():
    report = TerraformPlanScanner().scan(plan("azurerm_storage_account", {"allow_blob_public_access": True}))
    assert any(item.rule_id == "AZ-STO-001" for item in report.findings)


def test_detects_gcp_public_iam_member():
    report = TerraformPlanScanner().scan(plan("google_project_iam_member", {"member": "allUsers"}))
    assert any(item.rule_id == "GCP-IAM-001" for item in report.findings)


def test_detects_privileged_kubernetes_container():
    after = {"spec": {"container": [{"security_context": {"privileged": True}}]}}
    report = TerraformPlanScanner().scan(plan("kubernetes_pod", after))
    assert any(item.rule_id == "K8S-SEC-001" for item in report.findings)


def test_deletion_is_not_misreported_as_new_exposure():
    p = {"resource_changes": [{"address": "x", "type": "aws_s3_bucket", "change": {"actions": ["delete"], "after": {"acl": "public-read"}}}]}
    assert TerraformPlanScanner().scan(p).findings == ()


def test_invalid_plan_fails_closed():
    with pytest.raises(ValueError):
        TerraformPlanScanner().scan({"resource_changes": "not-a-list"})

def test_missing_resource_changes_is_not_a_clean_plan():
    with pytest.raises(ValueError):
        TerraformPlanScanner().scan({})

@pytest.mark.parametrize("actions", [[], ["unexpected"]])
def test_unknown_actions_require_review(actions):
    p = plan("aws_s3_bucket", {"acl": "private"})
    p["resource_changes"][0]["change"]["actions"] = actions
    assert TerraformPlanScanner().scan(p).decision != "allow"

def test_unresolved_after_state_requires_review():
    p = plan("aws_s3_bucket", {"acl": "private"})
    p["resource_changes"][0]["change"]["after_unknown"] = {"acl": True}
    assert TerraformPlanScanner().scan(p).decision != "allow"

def test_malformed_nested_attributes_require_review():
    p = plan("aws_security_group", {"ingress": 123})
    assert TerraformPlanScanner().scan(p).decision != "allow"
