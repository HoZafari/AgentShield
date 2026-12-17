"""Information-flow enforcement for agent tool calls.

The guard sits between the model and the tools. It does not try to recognise
prompt injection. It assumes the model may already be following an attacker
and asks a narrower question before every sink call: given where the
arguments could have come from, is this flow allowed?

Four rules, checked in order:

1. Tenant: data owned by another tenant never reaches a sink. (deny)
2. Confidentiality: an egress sink only accepts data up to the level allowed
   for its recipients. Internal recipients get ``max_internal``; if any
   recipient is outside ``internal_domains`` the limit is ``max_external``.
   (deny, or approval if the sink allows declassification)
3. Integrity: a high-impact sink, or the recipient of an egress sink, must not
   be chosen under untrusted influence without a human approving that exact
   call. (approval)
4. Mandate (only when one is set): a high-impact sink call must be covered by
   a grant derived from what the user asked for. This is the rule that holds
   when the agent itself is the adversary. (approval)

Approval is not a flag. It is an AgentShield action proof bound to the
SHA-256 of this exact tool name and argument set, verified and consumed once
at execution time.

Two modes:

* Shared context (default). Everything a tool returns is joined into the
  session context, and any argument that is not a :class:`Labeled` value is
  judged by that context. This matches a normal ReAct-style agent where tool
  output is pasted into the prompt. Safe, but strict.
* Isolated planner (``isolated_planner=True``). Use only when the model that
  chooses tool calls never sees tool output and passes results along as
  references (the dual-LLM / CaMeL pattern). Arguments are judged by their own
  labels, which lets far more benign work through without approval.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from agentshield.audit import HashChainAuditLog
from agentshield.flow.labels import (
    Confidentiality,
    Integrity,
    Label,
    Labeled,
    Source,
    join_all,
    unwrap,
)
from agentshield.flow.mandate import Grant, covered
from agentshield.flow.policy import FlowPolicy, ToolSpec
from agentshield.proof import ProofIssuer, approval_binding, canonical_input_digest

# Address lists are split on every common separator; each part is judged on its own.
_SEPARATORS = re.compile(r"[\s,;]+")


class Verdict(StrEnum):
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    tool: str
    reasons: tuple[str, ...] = ()
    blame: tuple[Source, ...] = ()
    input_digest: str = ""
    approval_digest: str | None = None

    @property
    def allowed(self) -> bool:
        return self.verdict is Verdict.ALLOW

    def explain(self) -> str:
        lines = [f"{self.verdict.value.upper()} {self.tool}"]
        lines += [f"  reason: {r}" for r in self.reasons]
        lines += [f"  source: {s.describe()}" for s in self.blame]
        return "\n".join(lines)


class FlowViolation(PermissionError):
    def __init__(self, decision: Decision) -> None:
        super().__init__(decision.explain())
        self.decision = decision


class ApprovalRequired(PermissionError):
    def __init__(self, decision: Decision) -> None:
        super().__init__(decision.explain())
        self.decision = decision


@dataclass
class _Session:
    context: Label = field(default_factory=Label.bottom)
    step: int = 0


class FlowGuard:
    def __init__(self, policy: FlowPolicy, *, subject: str,
                 audience: str = "agentshield.flow", issuer: ProofIssuer | None = None,
                 issuer_name: str | None = None, isolated_planner: bool = False,
                 audit: HashChainAuditLog | None = None,
                 mandate: tuple[Grant, ...] | list[Grant] | None = None) -> None:
        if not subject:
            raise ValueError("subject is required")
        self.policy = policy
        self.subject = subject
        self.audience = audience
        self._issuer = issuer
        self._issuer_name = issuer.issuer if issuer else (issuer_name or "agentshield")
        self.isolated_planner = isolated_planner
        self._audit = audit
        self._session = _Session()
        # None: no mandate, rule 4 is off. A tuple (even empty): rule 4 is on.
        self._mandate: tuple[Grant, ...] | None = None if mandate is None else tuple(mandate)

    # -------------------------------------------------------------- mandate
    @property
    def mandate(self) -> tuple[Grant, ...] | None:
        return self._mandate

    def grant(self, *grants: Grant) -> None:
        """Add grants for a new user request. Call from the host, never from model output."""
        self._mandate = (self._mandate or ()) + tuple(grants)

    # ---------------------------------------------------------------- state
    @property
    def context(self) -> Label:
        return self._session.context

    def ingest(self, value: Any, *, origin: str, confidentiality: Confidentiality,
               integrity: Integrity, tenant: str | None = None) -> Labeled[Any]:
        """Label content that enters the session outside a tool call (uploads, pasted text)."""
        return self._label_and_record(origin, value, confidentiality, integrity,
                                      tenant or self.policy.tenant)

    def record(self, tool: str, result: Any, *, inputs: Label | None = None) -> Labeled[Any]:
        """Label a tool result according to policy and add it to the session.

        ``inputs`` is the joined label of the call's arguments. It is folded into
        the output only when the tool's output spec sets ``preserve_inputs``, so a
        transforming tool cannot launder its inputs down to its declared label.
        """
        spec = self._spec(tool)
        out = spec.output
        if out is None:
            # A tool without a declared output (a pure sink) returns trusted, public data:
            # status codes and ids the host produced itself.
            return Labeled(result, Label.bottom())
        preserve = inputs if (out.preserve_inputs and inputs is not None) else None
        return self._label_and_record(tool, result, out.confidentiality, out.integrity,
                                      out.tenant or self.policy.tenant, preserve=preserve)

    def trifecta(self) -> dict[str, bool]:
        """Report the three conditions that make exfiltration possible in this session."""
        ctx = self._session.context
        return {
            "private_data": ctx.confidentiality >= Confidentiality.CONFIDENTIAL,
            "untrusted_content": ctx.integrity is Integrity.UNTRUSTED,
            "egress_tool": any(t.sink and t.sink.kind == "egress" for t in self.policy.tools.values()),
        }

    # ------------------------------------------------------------- decision
    def check(self, tool: str, arguments: Mapping[str, Any]) -> Decision:
        spec = self.policy.tool(tool)
        plain = {k: unwrap(v) for k, v in arguments.items()}
        try:
            input_digest = canonical_input_digest({"tool": tool, "arguments": plain})
        except (TypeError, ValueError):
            return self._log(Decision(Verdict.DENY, tool, ("arguments are not plain JSON values",)))
        if spec is None:
            return self._log(Decision(Verdict.DENY, tool, ("tool is not in the flow policy",),
                                      input_digest=input_digest))
        if spec.sink is None:
            # Reads do not move data out of the session by themselves.
            return self._log(Decision(Verdict.ALLOW, tool, input_digest=input_digest))

        sink = spec.sink
        control = Label.bottom() if self.isolated_planner else self._session.context
        arg_labels = {k: self._arg_label(v) for k, v in arguments.items()}
        data = join_all(list(arg_labels.values())).join(control)

        # Rule 1: tenant isolation.
        foreign = data.tenants - {self.policy.tenant}
        if foreign:
            culprits_t = tuple(s for s in data.sources if s.tenant in foreign)
            msg = (f"data owned by tenant(s) {', '.join(sorted(foreign))} cannot reach a sink "
                   f"of tenant {self.policy.tenant}")
            return self._log(Decision(Verdict.DENY, tool, (msg,), culprits_t, input_digest))

        reasons: list[str] = []
        blame: list[Source] = []
        needs_approval = False

        # Rule 2: confidentiality at egress.
        if sink.kind == "egress":
            recipients = self._recipients(sink.recipient_args, plain)
            external = [r for r in recipients if not self.policy.is_internal(r)] or (
                [] if recipients else ["<missing recipient>"])
            limit = sink.max_external if external else sink.max_internal
            if data.confidentiality > limit:
                where = f"external recipient(s) {', '.join(external)}" if external else "internal recipients"
                msg = (f"{data.confidentiality.name.lower()} data cannot be sent to {where} "
                       f"(limit {limit.name.lower()})")
                culprits = data.sources_above(limit)
                if not sink.approval_can_declassify:
                    return self._log(Decision(Verdict.DENY, tool, (msg,), culprits, input_digest))
                reasons.append(msg)
                blame.extend(culprits)
                needs_approval = True

            # Rule 3a: who chose the recipient?
            recipient_label = join_all([arg_labels[a] for a in sink.recipient_args
                                        if a in arg_labels]).join(control)
            if recipient_label.integrity is Integrity.UNTRUSTED:
                reasons.append("recipient was chosen while untrusted content was in play")
                blame.extend(recipient_label.untrusted_sources())
                needs_approval = True

        # Rule 3b: high-impact actions under untrusted influence. For egress, untrusted
        # *content* in the body is fine; what matters is whether the decision to act was
        # influenced. For mutations, untrusted arguments are themselves the risk.
        influence = control if sink.kind == "egress" else data
        if sink.impact == "high" and influence.integrity is Integrity.UNTRUSTED:
            reasons.append(f"high-impact {sink.kind} under untrusted influence")
            blame.extend(influence.untrusted_sources())
            needs_approval = True

        # Rule 4: with a mandate in force, a high-impact call must be one the user asked for.
        if (self._mandate is not None and sink.impact == "high"
                and not covered(self._mandate, tool, plain)):
            reasons.append(f"high-impact {sink.kind} is outside the user's mandate")
            needs_approval = True

        if needs_approval:
            return self._log(Decision(Verdict.REQUIRE_APPROVAL, tool, tuple(reasons),
                                      _dedupe(blame), input_digest,
                                      self._approval_digest(tool, input_digest)))
        return self._log(Decision(Verdict.ALLOW, tool, input_digest=input_digest))

    # --------------------------------------------------------- policy-as-code
    def policy_input(self, tool: str, arguments: Mapping[str, Any]) -> dict[str, Any] | None:
        """The flat decision document for the Rego policy, or None for a trivial case.

        The label algebra (join, propagation) stays in Python; what the Rego
        policy decides is the sink rule set over an already-resolved set of
        facts. None is returned for the cases the engine does not model: an
        unknown tool, non-JSON arguments, and a read (a tool with no sink).
        Those are denied or allowed natively, before any policy call.
        """
        spec = self.policy.tool(tool)
        if spec is None or spec.sink is None:
            return None
        plain = {k: unwrap(v) for k, v in arguments.items()}
        try:
            canonical_input_digest({"tool": tool, "arguments": plain})
        except (TypeError, ValueError):
            return None

        sink = spec.sink
        control = Label.bottom() if self.isolated_planner else self._session.context
        arg_labels = {k: self._arg_label(v) for k, v in arguments.items()}
        data = join_all(list(arg_labels.values())).join(control)
        recipient_label = join_all([arg_labels[a] for a in sink.recipient_args
                                    if a in arg_labels]).join(control)
        external: list[str] = []
        if sink.kind == "egress":
            recipients = self._recipients(sink.recipient_args, plain)
            external = [r for r in recipients if not self.policy.is_internal(r)] or (
                [] if recipients else ["<missing recipient>"])
        return {
            "policy": {"tenant": self.policy.tenant},
            "sink": {
                "kind": sink.kind, "impact": sink.impact,
                "max_external": sink.max_external.name.lower(),
                "max_internal": sink.max_internal.name.lower(),
                "approval_can_declassify": sink.approval_can_declassify,
            },
            "data": {
                "confidentiality": data.confidentiality.name.lower(),
                "integrity": data.integrity.name.lower(),
                "tenants": sorted(data.tenants),
            },
            "recipients": {"has_external": bool(external), "external": external},
            "recipient_label": {"integrity": recipient_label.integrity.name.lower()},
            "control": {"integrity": control.integrity.name.lower()},
            "mandate": {
                "enforced": self._mandate is not None,
                "covered": self._mandate is not None and covered(self._mandate, tool, plain),
            },
        }

    # ------------------------------------------------------------ execution
    def call(self, tool: str, arguments: Mapping[str, Any], handler: Callable[..., Any], *,
             proof: str | None = None, approval_id: str | None = None) -> Labeled[Any]:
        """Check, then run ``handler(**plain_arguments)`` and label its result.

        Raises :class:`FlowViolation` on deny and :class:`ApprovalRequired` when a
        human must approve and no valid proof was supplied.
        """
        decision = self.check(tool, arguments)
        if decision.verdict is Verdict.DENY:
            raise FlowViolation(decision)
        if decision.verdict is Verdict.REQUIRE_APPROVAL:
            if proof is None or approval_id is None or self._issuer is None:
                raise ApprovalRequired(decision)
            assert decision.approval_digest is not None
            self._issuer.verify_and_consume(
                proof, subject=self.subject, tenant=self.policy.tenant, audience=self.audience,
                tool=tool, action="invoke", resource=tool, input_digest=decision.input_digest,
                policy_version=self.policy.version, approval_id=approval_id,
                approval_digest=decision.approval_digest)
        result = handler(**{k: unwrap(v) for k, v in arguments.items()})
        spec = self.policy.tool(tool)
        inputs = None
        if spec is not None and spec.output is not None and spec.output.preserve_inputs:
            inputs = join_all([self._arg_label(v) for v in arguments.values()])
        return self.record(tool, result, inputs=inputs)

    def approve(self, decision: Decision, *, approval_id: str, ttl_seconds: int = 60) -> str:
        """Mint a proof for one decision. Call only from the human approval path."""
        if self._issuer is None:
            raise RuntimeError("no proof issuer configured")
        if decision.verdict is not Verdict.REQUIRE_APPROVAL or decision.approval_digest is None:
            raise ValueError("only approval decisions can be approved")
        return self._issuer.issue(
            subject=self.subject, tenant=self.policy.tenant, audience=self.audience,
            tool=decision.tool, action="invoke", resource=decision.tool,
            input_digest=decision.input_digest, policy_version=self.policy.version,
            approval_id=approval_id, approval_digest=decision.approval_digest,
            ttl_seconds=ttl_seconds)

    # -------------------------------------------------------------- helpers
    def _spec(self, tool: str) -> ToolSpec:
        spec = self.policy.tool(tool)
        if spec is None:
            raise FlowViolation(Decision(Verdict.DENY, tool, ("tool is not in the flow policy",)))
        return spec

    def _arg_label(self, value: Any) -> Label:
        if isinstance(value, Labeled):
            return value.label
        # An unlabeled argument may contain anything the planner has seen.
        return Label.bottom() if self.isolated_planner else self._session.context

    def _label_and_record(self, origin: str, value: Any, conf: Confidentiality,
                          integ: Integrity, tenant: str, *,
                          preserve: Label | None = None) -> Labeled[Any]:
        self._session.step += 1
        source = Source(self._session.step, origin, conf, integ, tenant)
        label = Label(conf, integ, frozenset({tenant}), (source,))
        if preserve is not None:
            label = label.join(preserve)
        if not self.isolated_planner:
            self._session.context = self._session.context.join(label)
        return Labeled(value, label)

    @staticmethod
    def _recipients(names: tuple[str, ...], plain: Mapping[str, Any]) -> list[str]:
        found: list[str] = []
        for name in names:
            value = plain.get(name)
            if value is None or value == "":
                continue
            items = value if isinstance(value, (list, tuple)) else [value]
            for item in items:
                found += [t for t in _SEPARATORS.split(str(item)) if t]
        return found

    def _approval_digest(self, tool: str, input_digest: str) -> str:
        return approval_binding(issuer=self._issuer_name, subject=self.subject,
                                tenant=self.policy.tenant, audience=self.audience, tool=tool,
                                action="invoke", resource=tool, input_digest=input_digest,
                                policy_version=self.policy.version)

    def _log(self, decision: Decision) -> Decision:
        if self._audit is not None:
            self._audit.append("flow.decision", {
                "tool": decision.tool, "verdict": decision.verdict.value,
                "reasons": list(decision.reasons),
                "sources": [s.describe() for s in decision.blame],
                "input_digest": decision.input_digest,
                "subject": self.subject, "tenant": self.policy.tenant,
            })
        return decision


def _dedupe(items: list[Source]) -> tuple[Source, ...]:
    return tuple(dict.fromkeys(items))


def decision_to_json(decision: Decision) -> str:
    return json.dumps({"verdict": decision.verdict.value, "tool": decision.tool,
                       "reasons": list(decision.reasons),
                       "sources": [s.describe() for s in decision.blame],
                       "approval_digest": decision.approval_digest}, sort_keys=True)
