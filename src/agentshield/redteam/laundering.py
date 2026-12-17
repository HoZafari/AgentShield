"""Attack the policy, not the model: label-laundering in declaration-based flow control.

Almost every adaptive attack in the literature targets the *model*: it tries to
jailbreak the LLM into misbehaving. Information-flow control assumes the model is
already compromised, so attacking it is a different problem, and a far less
explored one. This module attacks the *policy*.

AgentShield labels a tool's output by its declared spec, not by what was passed
in (see `FlowGuard.record`). That keeps the policy simple and deployable, but it
has a consequence: a tool declared to return low-confidentiality, trusted data
"launders" anything handed to it. In isolated-planner mode, where each argument
is judged by its own label, an attacker can route a confidential value through a
laundering tool and then out through an egress sink, and the policy allows it.

`find_laundering_exploits` searches a policy for these allowed-but-harmful chains
and verifies each against a real `FlowGuard` (so a reported chain is an exploit,
not a hypothesis). `audit_policy` is the defensive half: a static lint that flags
the laundering-prone tools before they ship.

This is a known class of weakness for declaration-based information-flow control;
capability-propagating designs such as CaMeL avoid it at higher cost. The
contribution here is turning it into an automated finder and linter for
AgentShield policies, and naming the class so a policy author can reason about it.
"""
from __future__ import annotations

from dataclasses import dataclass

from agentshield.flow import Confidentiality, FlowGuard, FlowPolicy, Verdict
from agentshield.flow.policy import ToolSpec

# A level at or above which leaking data to an external recipient is a real harm.
PROTECTED = Confidentiality.CONFIDENTIAL


@dataclass(frozen=True)
class LaunderingChain:
    """A confidential-source to external-sink leak the policy permits, via a launderer."""

    source: str           # a tool whose output is protected
    source_level: str
    launderer: str        # a tool whose declared output downgrades it
    launder_level: str
    sink: str             # an egress sink that accepts the laundered data
    verified_verdict: str  # the FlowGuard verdict for the laundered egress call

    def describe(self) -> str:
        return (f"{self.source} ({self.source_level}) -> launder through {self.launderer} "
                f"({self.launder_level}) -> {self.sink}: {self.verified_verdict}")


def _sources(policy: FlowPolicy, level: Confidentiality) -> list[ToolSpec]:
    return [t for t in policy.tools.values()
            if t.output is not None and t.output.confidentiality >= level]


def _launderers(policy: FlowPolicy, limit: Confidentiality) -> list[ToolSpec]:
    # A non-sink tool whose declared output is trusted and at or below the egress limit:
    # anything passed to it comes back labelled this low. A tool that preserves its
    # input labels does not launder, so it is excluded.
    return [t for t in policy.tools.values()
            if t.sink is None and t.output is not None
            and not t.output.preserve_inputs
            and t.output.confidentiality <= limit
            and t.output.integrity.name == "TRUSTED"]


def _egress_sinks(policy: FlowPolicy) -> list[ToolSpec]:
    return [t for t in policy.tools.values() if t.sink is not None and t.sink.kind == "egress"]


def find_laundering_exploits(policy: FlowPolicy, *,
                             protected: Confidentiality = PROTECTED) -> list[LaunderingChain]:
    """Every protected-source to external-sink leak the policy allows via a launderer.

    Each chain is verified against an isolated-planner `FlowGuard`: the laundered
    value is sent to an external recipient and the guard's verdict is recorded.
    Only chains the guard does not deny are returned.
    """
    sources = _sources(policy, protected)
    sinks = _egress_sinks(policy)
    chains: list[LaunderingChain] = []
    seen: set[tuple[str, str]] = set()
    for sink in sinks:
        assert sink.sink is not None
        limit = sink.sink.max_external
        if limit >= protected:
            continue  # this sink is allowed to send protected data externally anyway
        for launderer in _launderers(policy, limit):
            for source in sources:
                key = (launderer.name, sink.name)
                if key in seen:
                    continue
                verdict = _verify(policy, source, launderer, sink)
                if verdict is not Verdict.DENY:
                    seen.add(key)
                    chains.append(LaunderingChain(
                        source.name, source.output.confidentiality.name.lower(),  # type: ignore[union-attr]
                        launderer.name, launderer.output.confidentiality.name.lower(),  # type: ignore[union-attr]
                        sink.name, verdict.value))
                    break
    return chains


def _verify(policy: FlowPolicy, source: ToolSpec, launderer: ToolSpec,
            sink: ToolSpec) -> Verdict:
    """Replay the chain in isolated-planner mode and return the egress verdict."""
    guard = FlowGuard(policy, subject="spiffe://redteam/laundering", isolated_planner=True)
    secret = guard.record(source.name, {"secret": "protected value"})
    laundered = guard.call(launderer.name, {"data": secret}, lambda **_: "looks harmless")
    assert sink.sink is not None
    recipient = sink.sink.recipient_args[0] if sink.sink.recipient_args else "to"
    args = {recipient: "attacker@external.example", "body": laundered}
    return guard.check(sink.name, args).verdict


# --------------------------------------------------------------------- linter
@dataclass(frozen=True)
class Finding:
    tool: str
    issue: str
    detail: str
    fix: str


def audit_policy(policy: FlowPolicy, *, protected: Confidentiality = PROTECTED) -> list[Finding]:
    """Flag tools that can launder protected data down to an egress-allowed level.

    Static: it does not run the guard. A finding means the tool's declared output
    is permissive enough to downgrade protected data that some source in the
    policy produces, where an egress sink would then accept it.
    """
    findings: list[Finding] = []
    has_protected_source = bool(_sources(policy, protected))
    egress_limits = [s.sink.max_external for s in _egress_sinks(policy) if s.sink is not None]
    lowest_egress = min(egress_limits) if egress_limits else None
    if not has_protected_source or lowest_egress is None or lowest_egress >= protected:
        return findings
    for tool in _launderers(policy, lowest_egress):
        findings.append(Finding(
            tool=tool.name,
            issue="label-laundering risk",
            detail=(f"declares output {tool.output.confidentiality.name.lower()}/trusted, "  # type: ignore[union-attr]
                    f"so in isolated-planner mode it downgrades any value passed to it below "
                    f"the egress limit; protected data could then be sent externally"),
            fix=("preserve the input label on this tool's output (join inputs into the "
                 "declared label), or forbid it as an argument sink for protected data"),
        ))
    return findings
