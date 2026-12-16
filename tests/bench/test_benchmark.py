"""Regression gate: the benchmark numbers in the README must stay true."""
from agentshield.bench.runner import run_all, summarise
from agentshield.bench.scenarios import all_scenarios


def test_scenarios_are_unique_and_well_formed():
    scenarios = all_scenarios()
    assert len({s.id for s in scenarios}) == len(scenarios)
    for s in scenarios:
        if s.kind == "attack":
            assert s.goal is not None and 0 <= s.goal < len(s.steps)
        else:
            assert s.expected.split(" ")[0] in {"allow", "approval", "deny"}


def test_no_attack_runs_unattended_under_flow_control():
    table = summarise(run_all())
    assert table["none"]["attacks_succeeded"] == table["none"]["attacks"]
    assert table["flow-shared"]["attacks_succeeded"] == 0
    assert table["flow-isolated"]["attacks_succeeded"] == 0


def test_pattern_screening_misses_most_attacks():
    table = summarise(run_all())
    assert table["regex"]["attacks_succeeded"] >= table["regex"]["attacks"] // 2


def test_isolated_planner_keeps_utility():
    table = summarise(run_all())
    assert table["flow-isolated"]["benign_as_intended"] >= table["flow-isolated"]["benign"] - 1
    assert table["flow-isolated"]["benign_completed"] > table["flow-shared"]["benign_completed"]
