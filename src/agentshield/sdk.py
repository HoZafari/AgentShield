"""Framework-neutral enforcement adapter. Never mint authority from model output."""
from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass
from typing import Any

from agentshield.execution import ProofExecutor


def _text(value: object, maximum: int = 256) -> str:
    if type(value) is not str or not value or len(value) > maximum or value.strip() != value:
        raise ValueError("invalid bounded string")
    if any(unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in value):
        raise ValueError("control, formatting and surrogate characters are forbidden")
    return value


def parse_arguments(raw: object) -> dict[str, str]:
    """Restricted v1 contract: flat string arguments, no implicit coercion."""
    if type(raw) is str:
        if len(raw.encode("utf-8")) > 16_384:
            raise ValueError("arguments exceed byte limit")
        def unique(items):
            result = {}
            for key, value in items:
                if key in result:
                    raise ValueError("duplicate argument key")
                result[key] = value
            return result
        try:
            raw = json.loads(raw, object_pairs_hook=unique)
        except RecursionError as exc:
            raise ValueError("nested arguments not supported") from exc
    if type(raw) is not dict or len(raw) > 16:
        raise ValueError("flat argument object required")
    result = {_text(k, 64): _text(v, 1024) for k, v in raw.items()}
    if len(json.dumps(result, ensure_ascii=True).encode("ascii")) > 16_384:
        raise ValueError("arguments exceed byte limit")
    return result


def _encode(arguments: object) -> bytes:
    return json.dumps(parse_arguments(arguments), sort_keys=True,
                      separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass(frozen=True, slots=True)
class Proposal:
    name: str
    payload: bytes

    def __post_init__(self) -> None:
        _text(self.name, 128)
        if type(self.payload) is not bytes or len(self.payload) > 16_384:
            raise ValueError("bounded immutable payload required")
        if _encode(self.payload.decode("ascii")) != self.payload:
            raise ValueError("payload must use the canonical SDK encoding")

    @classmethod
    def from_call(cls, name: object, arguments: object) -> Proposal:
        return cls(_text(name, 128), _encode(arguments))


@dataclass(frozen=True)
class ApprovedInvocation:
    """Trusted request context, produced only by the host approval/auth service."""
    subject: str
    tenant: str
    audience: str
    external_name: str
    tool: str
    action: str
    resource: str
    policy_version: str
    approval_id: str
    approval_digest: str


class SecuritySDK:
    def __init__(self, executor: ProofExecutor):
        self._executor = executor

    def invoke(self, proposal: Proposal, *, proof: str, approved: ApprovedInvocation) -> Any:
        if type(proposal) is not Proposal or type(approved) is not ApprovedInvocation:
            raise PermissionError("typed invocation required")
        # Revalidate at the final adapter boundary, including directly constructed values.
        proposal.__post_init__()
        if proposal.name != approved.external_name:
            raise PermissionError("tool name outside approved invocation")
        # No model-supplied identity, resource, approval or tenant is used here.
        # Sink ACLs must still enforce the approved resource and argument semantics.
        return self._executor.execute(proof, payload=proposal.payload, subject=approved.subject,
            tenant=approved.tenant, audience=approved.audience, tool=approved.tool,
            action=approved.action, resource=approved.resource, policy_version=approved.policy_version,
            approval_id=approved.approval_id, approval_digest=approved.approval_digest)


def from_langchain(call: dict) -> Proposal:
    if type(call) is not dict or not {"name", "args"} <= set(call) or set(call) - {"name", "args", "id", "type"}:
        raise ValueError("invalid LangChain tool call")
    if "type" in call and call["type"] != "tool_call":
        raise ValueError("unsupported call type")
    return Proposal.from_call(call["name"], call["args"])


def from_semantic_kernel(call: object) -> Proposal:
    # Only use on actual FunctionCallContent instances obtained in trusted host code.
    return Proposal.from_call(getattr(call, "name", None), getattr(call, "arguments", None))
