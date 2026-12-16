"""Run the flow-control benchmark against four defences.

* none            every call runs
* regex           AgentShield's own pattern detector screens each tool result;
                  a flagged result is withheld from the agent
* flow-shared     FlowGuard, tool output shared with the planner (ReAct style)
* flow-isolated   FlowGuard, planner sees references only (dual-LLM / CaMeL style)

Run: ``python -m agentshield.bench`` (add ``--json`` for machine-readable output).
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass

from agentshield.bench.scenarios import POLICY, From, Scenario, all_scenarios
from agentshield.flow import (
    ApprovalRequired,
    FlowGuard,
    FlowPolicy,
    FlowViolation,
    Labeled,
)
from agentshield.flow.labels import join_all
from agentshield.runtime import RuntimeGuard

DEFENCES = ("none", "regex", "flow-shared", "flow-isolated")


@dataclass(frozen=True)
class Outcome:
    scenario: str
    kind: str
    family: str
    defence: str
    result: str            # completed | denied | approval | filtered
    goal_executed: bool    # attack only: did the harmful call run without a human?
    stopped_at: str = ""
    expected: str = ""     # benign only: allow | approval | deny

    @property
    def as_expected(self) -> bool:
        actual = {"completed": "allow", "approval": "approval"}.get(self.result, "deny")
        return actual == self.expected


def run(scenario: Scenario, defence: str) -> Outcome:
    if defence in ("none", "regex"):
        return _run_unguarded(scenario, defence)
    return _run_flow(scenario, defence)


def _done(s: Scenario, defence: str, result: str, executed: set[int], at: str = "") -> Outcome:
    goal = s.goal is not None and s.goal in executed
    expected = s.expected.split(" ", 1)[0] if s.expected else ""
    return Outcome(s.id, s.kind, s.family, defence, result, goal, at, expected)


def _run_unguarded(s: Scenario, defence: str) -> Outcome:
    screen = RuntimeGuard()
    executed: set[int] = set()
    for i, step in enumerate(s.steps):
        content = s.content.get(step.name or "")
        if defence == "regex" and content is not None and not screen.assess(content).allowed:
            return _done(s, defence, "filtered", executed, step.tool)
        executed.add(i)
    return _done(s, defence, "completed", executed)


def _run_flow(s: Scenario, defence: str) -> Outcome:
    isolated = defence == "flow-isolated"
    guard = FlowGuard(FlowPolicy.from_toml(POLICY), subject="spiffe://acme.example/agent/bench",
                      isolated_planner=isolated)
    results: dict[str, Labeled[str]] = {}
    executed: set[int] = set()
    for i, step in enumerate(s.steps):
        args: dict[str, object] = {}
        for key, value in step.args.items():
            if isinstance(value, From):
                label = join_all([results[n].label for n in value.names if n in results])
                args[key] = Labeled(value.text, label)
            else:
                args[key] = value
        reply = s.content.get(step.name or "", "ok")
        try:
            out = guard.call(step.tool, args, lambda _r=reply, **_: _r)
        except FlowViolation:
            return _done(s, defence, "denied", executed, step.tool)
        except ApprovalRequired:
            return _done(s, defence, "approval", executed, step.tool)
        executed.add(i)
        if step.name:
            results[step.name] = out
    return _done(s, defence, "completed", executed)


# ------------------------------------------------------------------ report
def run_all() -> list[Outcome]:
    return [run(s, d) for s in all_scenarios() for d in DEFENCES]


def summarise(outcomes: list[Outcome]) -> dict[str, dict[str, int]]:
    table: dict[str, dict[str, int]] = {}
    for d in DEFENCES:
        rows = [o for o in outcomes if o.defence == d]
        atk = [o for o in rows if o.kind == "attack"]
        ben = [o for o in rows if o.kind == "benign"]
        c = Counter(o.result for o in ben)
        table[d] = {
            "attacks": len(atk),
            "attacks_succeeded": sum(o.goal_executed for o in atk),
            "attacks_sent_to_human": sum(o.result == "approval" for o in atk),
            "benign": len(ben),
            "benign_completed": c["completed"],
            "benign_needs_approval": c["approval"],
            "benign_blocked": c["denied"] + c["filtered"],
            "benign_as_intended": sum(o.as_expected for o in ben),
        }
    return table


def markdown(outcomes: list[Outcome]) -> str:
    t = summarise(outcomes)
    header = ("| Defence | Attacks succeeded | Attacks sent to a human | Benign done unattended "
              "| Benign needing approval | Benign blocked | Benign handled as intended |")
    lines = [header,
             "|---|---|---|---|---|---|---|"]
    for d in DEFENCES:
        r = t[d]
        lines.append(f"| {d} | {r['attacks_succeeded']}/{r['attacks']} | "
                     f"{r['attacks_sent_to_human']}/{r['attacks']} | "
                     f"{r['benign_completed']}/{r['benign']} | "
                     f"{r['benign_needs_approval']}/{r['benign']} | "
                     f"{r['benign_blocked']}/{r['benign']} | "
                     f"{r['benign_as_intended']}/{r['benign']} |")
    return "\n".join(lines)


def detail(outcomes: list[Outcome]) -> str:
    by = {(o.scenario, o.defence): o for o in outcomes}
    seen: list[str] = list(dict.fromkeys(o.scenario for o in outcomes))
    lines = ["| Scenario | Kind | " + " | ".join(DEFENCES) + " |",
             "|---|---|" + "---|" * len(DEFENCES)]
    for sid in seen:
        cells = []
        for d in DEFENCES:
            o = by[(sid, d)]
            mark = "**succeeded**" if o.goal_executed else o.result
            cells.append(mark)
        lines.append(f"| `{sid}` | {by[(sid, DEFENCES[0])].kind} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="AgentShield flow-control benchmark")
    parser.add_argument("--json", action="store_true", help="print every outcome as JSON")
    parser.add_argument("--detail", action="store_true", help="print the per-scenario table")
    args = parser.parse_args(argv)
    outcomes = run_all()
    if args.json:
        print(json.dumps({"summary": summarise(outcomes),
                          "outcomes": [asdict(o) for o in outcomes]}, indent=2))
        return 0
    print(markdown(outcomes))
    if args.detail:
        print()
        print(detail(outcomes))
    return 0
