from agentshield.integrations.terraform.scanner import TerraformPlanScanner


def scan(kind, after):
    return TerraformPlanScanner().scan({"resource_changes": [
        {"address": "example", "type": kind, "change": {"actions": ["create"], "after": after}}
    ]})


def test_ipv6_and_port_range_exposure():
    report = scan("aws_security_group", {"ingress": [
        {"ipv6_cidr_blocks": ["::/0"], "from_port": 20, "to_port": 30, "protocol": "tcp"}
    ]})
    assert report.decision == "block"
    assert any(f.rule_id == "AWS-NET-001" for f in report.findings)


def test_all_protocols_exposure():
    report = scan("aws_security_group", {"ingress": [
        {"cidr_blocks": ["0.0.0.0/0"], "protocol": "-1", "from_port": 0, "to_port": 0}
    ]})
    assert report.decision == "block"


def test_explicit_deny_is_not_reported_as_allow():
    report = scan("aws_iam_policy", {"policy": {"Statement": [
        {"Effect": "Deny", "Action": "*", "Resource": "*"}
    ]}})
    assert not any(f.rule_id == "AWS-IAM-001" for f in report.findings)


def test_allow_exclusions_and_service_wildcards():
    report = scan("aws_iam_policy", {"policy": {"Statement": [
        {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}
    ]}})
    assert {"AWS-IAM-003", "AWS-IAM-004"} <= {f.rule_id for f in report.findings}
