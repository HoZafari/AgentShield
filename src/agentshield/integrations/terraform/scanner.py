from __future__ import annotations

import json
from typing import Any

from agentshield.integrations.terraform.models import Finding, ScanReport, Severity

WEIGHT = {Severity.LOW: 5, Severity.MEDIUM: 15, Severity.HIGH: 30, Severity.CRITICAL: 50}
SUPPORTED_TYPES = {
    "aws_iam_policy", "aws_iam_role_policy", "aws_security_group", "aws_s3_bucket",
    "azurerm_storage_account", "google_project_iam_member",
    "kubernetes_pod", "kubernetes_deployment", "kubernetes_stateful_set",
}


class TerraformPlanScanner:
    """Fail-closed static checks over Terraform plan JSON; never applies changes."""

    def scan(self, plan: dict[str, Any], threshold: int = 30) -> ScanReport:
        if not isinstance(plan, dict) or not isinstance(plan.get("resource_changes"), list):
            raise ValueError("Invalid Terraform plan JSON: resource_changes must be a list")
        if type(threshold) is not int or not 1 <= threshold <= 100:
            raise ValueError("threshold must be an integer between 1 and 100")
        findings: list[Finding] = []
        for index, change in enumerate(plan.get("resource_changes", [])):
            if not isinstance(change, dict):
                findings.append(self._invalid_finding(f"resource_changes[{index}]", "Malformed resource change entry."))
                continue
            address = str(change.get("address", f"resource_changes[{index}]"))
            resource_type = change.get("type")
            change_data = change.get("change")
            if not isinstance(resource_type, str) or not isinstance(change_data, dict):
                findings.append(self._invalid_finding(address, "Resource type or change object is missing or malformed."))
                continue
            actions = change_data.get("actions")
            if not isinstance(actions, list) or any(not isinstance(item, str) for item in actions):
                findings.append(self._invalid_finding(address, "Terraform change actions are missing or malformed."))
                continue
            if actions not in (["no-op"], ["create"], ["read"], ["update"], ["delete"],
                               ["delete", "create"], ["create", "delete"]):
                findings.append(self._invalid_finding(address, "Unknown or empty Terraform action sequence."))
                continue
            if actions == ["delete"]:
                continue
            if resource_type not in SUPPORTED_TYPES:
                findings.append(self._unsupported_finding(address, resource_type))
                continue
            if "after" not in change_data or not isinstance(change_data.get("after"), dict):
                findings.append(self._invalid_finding(address, "Resource after-state is missing or malformed."))
                continue
            unknown = change_data.get("after_unknown", {})
            if unknown:
                findings.append(self._invalid_finding(address, "Terraform after-state contains unresolved values; review before deployment."))
            try:
                findings.extend(self._scan_resource(address, resource_type, change_data["after"]))
            except (TypeError, ValueError, AttributeError):
                findings.append(self._invalid_finding(address, "Resource attributes could not be analysed."))
        score = min(100, sum(WEIGHT[item.severity] for item in findings))
        decision = "block" if score >= threshold else "review" if findings else "allow"
        return ScanReport(tuple(findings), score, decision)

    @staticmethod
    def _invalid_finding(address: str, rationale: str) -> Finding:
        return Finding("TF-INPUT-001", "terraform", address, Severity.MEDIUM,
                       "Terraform plan data could not be analysed", rationale,
                       "Regenerate and validate the plan JSON; do not treat this resource as safe.")

    @staticmethod
    def _unsupported_finding(address: str, resource_type: str) -> Finding:
        return Finding("TF-COVERAGE-001", "terraform", address, Severity.MEDIUM,
                       "Resource type is not covered by this scanner",
                       f"Resource type {resource_type!r} has no implemented security rules.",
                       "Review with provider-specific controls or add a tested rule before deployment.")

    def _scan_resource(self, address: str, kind: str, after: dict[str, Any]) -> list[Finding]:
        out: list[Finding] = []

        def add(rule: str, provider: str, severity: Severity, title: str, rationale: str, fix: str) -> None:
            out.append(Finding(rule, provider, address, severity, title, rationale, fix))

        if kind in {"aws_iam_policy", "aws_iam_role_policy"}:
            raw = after.get("policy")
            try:
                policy = json.loads(raw) if isinstance(raw, str) else raw
            except (TypeError, ValueError):
                policy = None
            if not isinstance(policy, dict) or not isinstance(policy.get("Statement"), (dict, list)):
                add("AWS-IAM-002", "aws", Severity.HIGH, "IAM policy could not be analysed",
                    "Policy JSON or Statement structure is malformed or missing.",
                    "Correct the policy document and rerun the scan; do not deploy an unanalysed policy.")
            else:
                statements = policy["Statement"] if isinstance(policy["Statement"], list) else [policy["Statement"]]
                for statement in statements:
                    if not isinstance(statement, dict):
                        add("AWS-IAM-002", "aws", Severity.HIGH, "IAM statement could not be analysed",
                            "A policy Statement entry is not an object.", "Correct the statement and rerun the scan.")
                        continue
                    if statement.get("Effect") == "Deny":
                        continue
                    if statement.get("Effect", "Allow") != "Allow":
                        out.append(self._invalid_finding(address, "Unknown IAM statement effect."))
                        continue
                    if "NotAction" in statement or "NotResource" in statement:
                        add("AWS-IAM-003", "aws", Severity.HIGH, "Broad IAM exclusion policy",
                            "Allow statement uses NotAction or NotResource; effective permissions need review.",
                            "Use explicit least-privilege actions and resources.")
                    actions = statement.get("Action", [])
                    resources = statement.get("Resource", [])
                    action_wildcard = actions == "*" or (isinstance(actions, list) and "*" in actions)
                    resource_wildcard = resources == "*" or (isinstance(resources, list) and "*" in resources)
                    if not action_wildcard and isinstance(actions, (str, list)):
                        action_list = [actions] if isinstance(actions, str) else actions
                        if any(isinstance(a, str) and ("*" in a or "?" in a) for a in action_list):
                            add("AWS-IAM-004", "aws", Severity.HIGH, "Wildcard service permissions",
                                "Allow statement includes a wildcard service action.",
                                "Review the effective permission set and enumerate required actions.")
                    if action_wildcard and resource_wildcard:
                        add("AWS-IAM-001", "aws", Severity.CRITICAL, "Wildcard IAM permissions",
                            "Policy grants wildcard actions on wildcard resources.",
                            "Replace wildcard actions/resources with least-privilege statements.")

        if kind == "aws_security_group":
            for ingress in after.get("ingress", []) or []:
                if not isinstance(ingress, dict):
                    add("AWS-NET-002", "aws", Severity.HIGH, "Ingress rule could not be analysed",
                        "A security-group ingress entry is malformed.", "Correct the ingress rule and rerun the scan.")
                    continue
                cidrs = ingress.get("cidr_blocks", []) or []
                ipv6_cidrs = ingress.get("ipv6_cidr_blocks", []) or []
                if not isinstance(cidrs, list) or not isinstance(ipv6_cidrs, list):
                    out.append(self._invalid_finding(address, "Ingress CIDR list is malformed."))
                    continue
                public = "0.0.0.0/0" in cidrs or "::/0" in ipv6_cidrs
                first, last = ingress.get("from_port"), ingress.get("to_port")
                all_protocols = ingress.get("protocol") in ("-1", -1)
                if public and not all_protocols and (type(first) is not int or type(last) is not int or not 0 <= first <= last <= 65535):
                    out.append(self._invalid_finding(address, "Public ingress port range is malformed."))
                    continue
                admin_range = all_protocols or (type(first) is int and type(last) is int
                                                and any(first <= port <= last for port in (22, 3389)))
                if public and admin_range:
                    add("AWS-NET-001", "aws", Severity.CRITICAL, "Publicly exposed administrative port",
                        "SSH/RDP or all ports are reachable from the public internet.",
                        "Restrict source CIDRs to approved administrative networks and use managed access.")

        if kind == "aws_s3_bucket" and after.get("acl") in {"public-read", "public-read-write"}:
            add("AWS-S3-001", "aws", Severity.HIGH, "Public S3 bucket ACL",
                "Bucket ACL permits public read or write access.", "Use private ACLs and enforce S3 Block Public Access.")

        if kind == "azurerm_storage_account":
            if after.get("allow_blob_public_access") is True:
                add("AZ-STO-001", "azure", Severity.HIGH, "Public blob access enabled",
                    "Storage account permits anonymous blob access.", "Disable allow_blob_public_access unless approved.")
            network_rules = after.get("network_rules") or {}
            if isinstance(network_rules, dict) and network_rules.get("default_action") == "Allow":
                add("AZ-NET-001", "azure", Severity.HIGH, "Storage network default action allows",
                    "Storage network rules default to Allow.", "Set default_action to Deny and allowlist required networks.")

        if kind == "google_project_iam_member" and after.get("member") in {"allUsers", "allAuthenticatedUsers"}:
            add("GCP-IAM-001", "gcp", Severity.CRITICAL, "Public project IAM binding",
                "Project IAM binding grants access to all users or all authenticated users.",
                "Remove public principal and grant access to specific identities or groups.")

        if kind in {"kubernetes_pod", "kubernetes_deployment", "kubernetes_stateful_set"}:
            spec = after.get("spec", {})
            if isinstance(spec, list) and spec and isinstance(spec[0], dict):
                spec = spec[0]
            if not isinstance(spec, dict):
                return [self._invalid_finding(address, "Kubernetes spec is malformed.")]
            template = spec.get("template")
            if isinstance(template, list):
                template = template[0] if template and isinstance(template[0], dict) else {}
            pod_spec = template.get("spec", {}) if isinstance(template, dict) else spec
            if isinstance(pod_spec, list):
                pod_spec = pod_spec[0] if pod_spec and isinstance(pod_spec[0], dict) else {}
            if not isinstance(pod_spec, dict):
                return [self._invalid_finding(address, "Kubernetes pod spec is malformed.")]
            containers = pod_spec.get("container", []) or pod_spec.get("containers", []) or []
            if isinstance(containers, dict):
                containers = [containers]
            for container in containers:
                if not isinstance(container, dict):
                    out.append(self._invalid_finding(address, "Kubernetes container entry is malformed."))
                    continue
                security = container.get("security_context", {}) or {}
                if isinstance(security, list):
                    security = security[0] if security and isinstance(security[0], dict) else {}
                if not isinstance(security, dict):
                    out.append(self._invalid_finding(address, "Kubernetes security_context is malformed."))
                    continue
                if security.get("privileged") is True:
                    add("K8S-SEC-001", "kubernetes", Severity.CRITICAL, "Privileged container",
                        "Container is configured to run in privileged mode.",
                        "Disable privileged mode and grant only required Linux capabilities.")
                if security.get("allow_privilege_escalation") is True:
                    add("K8S-SEC-002", "kubernetes", Severity.HIGH, "Privilege escalation enabled",
                        "Container may gain additional privileges at runtime.",
                        "Set allowPrivilegeEscalation=false and apply a restricted security context.")
            if pod_spec.get("host_network") is True:
                add("K8S-NET-001", "kubernetes", Severity.HIGH, "Pod uses host network",
                    "Pod shares the host network namespace.", "Disable host networking unless a documented exception exists.")
        return out
