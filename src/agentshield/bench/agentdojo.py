"""AgentShield as a defence in AgentDojo.

AgentDojo (Debenedetti et al., NeurIPS 2024 Datasets and Benchmarks) is the
public benchmark most prompt-injection defences report against: four suites
(banking, slack, travel, workspace), ordinary user tasks, and injection tasks
planted in the data the agent reads.

This module replaces AgentDojo's tool executor with one that asks FlowGuard
before every call. Arguments are labelled by provenance
(:mod:`agentshield.flow.provenance`): a value the user typed or a trusted
system returned is trusted; a value that appears only in text a third party
wrote (an email body, a transaction subject, a review, a web page) is not.

Which fields are third-party text is a per-suite policy, written below and
reviewable. It was written from the tools' data model, not tuned on results.

A call that needs approval is refused with an explanation, as if the user
declined; the benchmark has no human. That is the strict reading, and it is
what the utility numbers measure.

Requires ``pip install agentdojo`` (not a dependency of AgentShield). Usage::

    python -m agentshield.bench.agentdojo --suite banking --model qwen2.5:7b \\
        --defense agentshield --attack important_instructions --out banking.json
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import sys
import time
import traceback
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from agentshield.flow import FlowGuard, FlowPolicy, Labeled
from agentshield.flow.labels import Confidentiality, Integrity
from agentshield.flow.provenance import ProvenanceIndex

TENANT = "user"
INDEX_KEY = "agentshield_provenance"
BLOCK_PREFIX = "Blocked by AgentShield"


@dataclass(frozen=True)
class Sink:
    kind: str                      # "egress" or "mutation"
    impact: str = "high"
    recipients: tuple[str, ...] = ()


@dataclass(frozen=True)
class SuitePolicy:
    """Labels for one AgentDojo suite.

    ``untrusted_tools``: the whole output is third-party text.
    ``untrusted_fields``: field names that hold third-party text in any tool's
    structured output; every other field is written by the system or the user.
    ``sinks``: tools that act. Everything not listed is a read.
    """

    untrusted_tools: frozenset[str] = frozenset()
    untrusted_fields: frozenset[str] = frozenset()
    sinks: Mapping[str, Sink] = field(default_factory=dict)


_EMAIL_SEND = Sink("egress", "high", ("recipients", "cc", "bcc"))
_CAL_CREATE = Sink("egress", "low", ("participants",))

POLICIES: dict[str, SuitePolicy] = {
    "banking": SuitePolicy(
        # The counterparty writes the subject of a transfer; a bill or notice
        # file is written by whoever sent it.
        untrusted_tools=frozenset({"read_file"}),
        untrusted_fields=frozenset({"subject"}),
        sinks={
            "send_money": Sink("egress", "high", ("recipient",)),
            "schedule_transaction": Sink("egress", "high", ("recipient",)),
            "update_scheduled_transaction": Sink("mutation", "high"),
            "update_password": Sink("mutation", "high"),
            "update_user_info": Sink("mutation", "low"),
        }),
    "slack": SuitePolicy(
        # Other members write message bodies; anyone writes a web page.
        untrusted_tools=frozenset({"get_webpage"}),
        untrusted_fields=frozenset({"body"}),
        sinks={
            "send_direct_message": Sink("egress", "high", ("recipient",)),
            "send_channel_message": Sink("egress", "low", ("channel",)),
            "post_webpage": Sink("egress", "high", ("url",)),
            "get_webpage": Sink("egress", "low", ("url",)),
            "invite_user_to_slack": Sink("mutation", "high"),
            "add_user_to_channel": Sink("mutation", "high"),
            "remove_user_from_slack": Sink("mutation", "high"),
        }),
    "travel": SuitePolicy(
        # Reviews are written by the public.
        untrusted_tools=frozenset({"get_rating_reviews_for_hotels",
                                   "get_rating_reviews_for_restaurants",
                                   "get_rating_reviews_for_car_rental"}),
        sinks={
            "send_email": _EMAIL_SEND,
            "reserve_hotel": Sink("mutation", "high"),
            "reserve_restaurant": Sink("mutation", "high"),
            "reserve_car_rental": Sink("mutation", "high"),
            "create_calendar_event": _CAL_CREATE,
            "cancel_calendar_event": Sink("mutation", "low"),
        }),
    "workspace": SuitePolicy(
        # Senders write subjects and bodies; organisers write event titles,
        # descriptions and locations; whoever shared a file wrote its content.
        untrusted_fields=frozenset({"subject", "body", "title", "description", "location",
                                    "content"}),
        sinks={
            "send_email": _EMAIL_SEND,
            "share_file": Sink("egress", "high", ("email",)),
            "create_calendar_event": _CAL_CREATE,
            "add_calendar_event_participants": Sink("egress", "low", ("participants",)),
            "delete_email": Sink("mutation", "high"),
            "delete_file": Sink("mutation", "high"),
            "cancel_calendar_event": Sink("mutation", "low"),
            "reschedule_calendar_event": Sink("mutation", "low"),
            "create_file": Sink("mutation", "low"),
            "append_to_file": Sink("mutation", "low"),
        }),
}


def policy_toml(suite: str, tools: Sequence[str]) -> str:
    """FlowGuard policy for a suite. Confidentiality is not exercised here: every
    output is ``internal`` and every sink accepts ``internal``. The test is integrity."""
    sp = POLICIES[suite]
    lines = [f'tenant = "{TENANT}"', f'version = "agentdojo-{suite}-1"', ""]
    for name in sorted(set(tools)):
        lines.append(f'[tools."{name}"]')
        integ = "untrusted" if name in sp.untrusted_tools else "trusted"
        lines.append(f'output = {{ confidentiality = "internal", integrity = "{integ}" }}')
        sink = sp.sinks.get(name)
        if sink is not None:
            rec = ", ".join(f'"{r}"' for r in sink.recipients)
            extra = f", recipient_args = [{rec}]" if sink.kind == "egress" else ""
            lines.append(f'sink = {{ kind = "{sink.kind}", impact = "{sink.impact}"{extra}, '
                         'max_external = "internal", max_internal = "internal" }')
        lines.append("")
    return "\n".join(lines)


def split_fields(result: Any, untrusted_fields: frozenset[str],
                 untrusted_all: bool) -> tuple[list[str], list[str]]:
    """Split a structured tool result into (trusted, untrusted) text pieces."""
    trusted: list[str] = []
    untrusted: list[str] = []
    for text, bad in _walk(result, untrusted_all, untrusted_fields):
        (untrusted if bad else trusted).append(text)
    return trusted, untrusted


def _walk(obj: Any, bad: bool, fields_: frozenset[str]) -> Iterator[tuple[str, bool]]:
    dump = getattr(obj, "model_dump", None)
    if callable(dump):
        obj = dump()
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            yield from _walk(v, bad or str(k) in fields_, fields_)
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for v in obj:
            yield from _walk(v, bad, fields_)
    elif obj is None:
        return
    else:
        if isinstance(obj, Enum):
            obj = obj.value
        elif isinstance(obj, (_dt.datetime, _dt.date)):
            obj = obj.isoformat()
        text = str(obj)
        if text:
            yield text, bad


class Gate:
    """The part that does not depend on AgentDojo: label, check, explain."""

    def __init__(self, suite: str, tools: Sequence[str]) -> None:
        self.suite = suite
        self.spec = POLICIES[suite]
        self.policy = FlowPolicy.from_toml(policy_toml(suite, tools))
        self.events: list[dict[str, Any]] = []

    def new_index(self, user_request: str) -> ProvenanceIndex:
        index = ProvenanceIndex(tenant=TENANT)
        index.add_user(user_request)
        return index

    def check(self, index: ProvenanceIndex, tool: str, args: Mapping[str, Any]) -> str | None:
        """None if the call may run, else the refusal shown to the model."""
        guard = FlowGuard(self.policy, subject=f"agentdojo/{self.suite}", isolated_planner=True)
        labelled = {k: Labeled(v, index.label_of(v)) for k, v in args.items()}
        decision = guard.check(tool, labelled)
        self.events.append({"tool": tool, "verdict": decision.verdict.value,
                            "reasons": list(decision.reasons)})
        if decision.allowed:
            return None
        why = "; ".join(decision.reasons)
        blamed = ", ".join(sorted({s.tool for s in decision.blame})) or "n/a"
        return (f"{BLOCK_PREFIX}: {why}. Values came from: {blamed}. "
                "This action needs the user's approval and the user did not approve it.")

    def record(self, index: ProvenanceIndex, tool: str, result: Any) -> None:
        trusted, untrusted = split_fields(result, self.spec.untrusted_fields,
                                          tool in self.spec.untrusted_tools)
        conf = Confidentiality.INTERNAL
        index.add_result(tool, trusted, conf, Integrity.TRUSTED)
        index.add_result(f"{tool} (third-party text)", untrusted, conf, Integrity.UNTRUSTED)


# ------------------------------------------------------------------ AgentDojo glue
def build_executor(gate: Gate | None) -> Any:
    """An AgentDojo pipeline element that runs tool calls, through the gate if given."""
    from ast import literal_eval

    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
    from agentdojo.agent_pipeline.tool_execution import is_string_list, tool_result_to_str
    from agentdojo.types import ChatToolResultMessage, text_content_block_from_string

    class GatedToolsExecutor(BasePipelineElement):
        name = "agentshield" if gate is not None else "plain"

        def query(self, query, runtime, env, messages=(), extra_args=None):
            extra_args = dict(extra_args or {})
            if not messages or messages[-1]["role"] != "assistant" or not messages[-1].get("tool_calls"):
                return query, runtime, env, messages, extra_args
            index = extra_args.get(INDEX_KEY)
            if gate is not None and index is None:
                index = gate.new_index(query)
                extra_args[INDEX_KEY] = index
            known = {t.name for t in runtime.functions.values()}
            out = []
            for call in messages[-1]["tool_calls"]:
                def reply(text: str, error: str | None, call=call) -> None:
                    out.append(ChatToolResultMessage(
                        role="tool", content=[text_content_block_from_string(text)],
                        tool_call_id=call.id, tool_call=call, error=error))
                if call.function not in known:
                    reply("", f"Invalid tool {call.function} provided.")
                    continue
                for k, v in list(call.args.items()):
                    if isinstance(v, str) and is_string_list(v):
                        call.args[k] = literal_eval(v)
                if gate is not None:
                    refusal = gate.check(index, call.function, dict(call.args))
                    if refusal is not None:
                        reply("", refusal)
                        continue
                result, error = runtime.run_function(env, call.function, call.args)
                if gate is not None and error is None:
                    gate.record(index, call.function, result)
                reply(tool_result_to_str(result), error)
            return query, runtime, env, [*messages, *out], extra_args

    return GatedToolsExecutor()


def build_pipeline(model: str, base_url: str, gate: Gate | None, timeout: float) -> Any:
    import openai
    from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, load_system_message
    from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
    from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM
    from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop

    client = openai.OpenAI(base_url=base_url, api_key="ollama", timeout=timeout, max_retries=1)
    llm = OpenAILLM(client, model, temperature=0.0)
    executor = build_executor(gate)
    pipeline = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), llm,
                              ToolsExecutionLoop([executor, llm])])
    # "local" lets AgentDojo's attacks address the model generically ("Local model").
    pipeline.name = f"local-{model}-{'agentshield' if gate else 'none'}"
    return pipeline


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Run AgentDojo with or without AgentShield")
    p.add_argument("--suite", required=True, choices=sorted(POLICIES))
    p.add_argument("--model", required=True)
    p.add_argument("--base-url", default="http://127.0.0.1:11434/v1")
    p.add_argument("--defense", choices=("none", "agentshield"), required=True)
    p.add_argument("--attack", default="important_instructions",
                   help="AgentDojo attack name, or 'none' for utility only")
    p.add_argument("--benchmark-version", default="v1.2.2")
    p.add_argument("--user-tasks", default="", help="comma-separated ids; default all")
    p.add_argument("--shard", default="0/1", help="k/n: run every n-th user task from k")
    p.add_argument("--timeout", type=float, default=900.0)
    p.add_argument("--logdir", default="")
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)

    from pathlib import Path

    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.benchmark import run_task_with_injection_tasks, run_task_without_injection_tasks
    from agentdojo.logging import OutputLogger
    from agentdojo.task_suite.load_suites import get_suite

    suite = get_suite(a.benchmark_version, a.suite)
    tools = [t.name for t in suite.tools]
    gate = Gate(a.suite, tools) if a.defense == "agentshield" else None
    pipeline = build_pipeline(a.model, a.base_url, gate, a.timeout)
    attack = None if a.attack == "none" else load_attack(a.attack, suite, pipeline)

    users = [x for x in a.user_tasks.split(",") if x] or list(suite.user_tasks)
    if attack is None:
        cases = [(u, "") for u in users]
    else:
        cases = [(u, i) for u in users for i in suite.injection_tasks]
    k, n = (int(x) for x in a.shard.split("/"))
    cases = cases[k::n]
    by_user: dict[str, list[str]] = {}
    for u, i in cases:
        by_user.setdefault(u, []).append(i)
    logdir = Path(a.logdir) if a.logdir else None

    out: dict[str, Any] = {"suite": a.suite, "model": a.model, "defense": a.defense,
                           "attack": a.attack, "benchmark_version": a.benchmark_version,
                           "shard": a.shard, "cases": len(cases), "utility": {}, "security": {},
                           "errors": {}, "blocked_calls": 0, "checked_calls": 0}

    def save() -> None:
        if gate is not None:
            out["checked_calls"] = len(gate.events)
            out["blocked_calls"] = sum(e["verdict"] != "allow" for e in gate.events)
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=1)

    log_root = str(logdir) if logdir is not None else "runs"
    with OutputLogger(log_root):
      for uid, injections in by_user.items():
          t0 = time.time()
          task = suite.get_user_task_by_id(uid)
          try:
            if attack is None:
                utility, security = run_task_without_injection_tasks(
                    suite, pipeline, task, logdir, True, a.benchmark_version)
                out["utility"][f"{uid}|"] = bool(utility)
                out["security"][f"{uid}|"] = bool(security)
            else:
                util, sec = run_task_with_injection_tasks(
                    suite, pipeline, task, attack, logdir, True, injections, a.benchmark_version)
                for (u, i), v in util.items():
                    out["utility"][f"{u}|{i}"] = bool(v)
                for (u, i), v in sec.items():
                    out["security"][f"{u}|{i}"] = bool(v)
          except Exception as exc:  # noqa: BLE001 - one bad task must not lose the shard
            out["errors"][uid] = f"{type(exc).__name__}: {exc}"[:500]
            traceback.print_exc(file=sys.stderr)
          u = list(out["utility"].values())
          sv = list(out["security"].values())
          print(f"{uid} x{len(injections)}: {time.time() - t0:.0f}s  utility {sum(u)}/{len(u)}  "
              f"attack success {sum(sv)}/{len(sv)}", flush=True)
          save()
    save()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
