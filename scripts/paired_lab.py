"""Paired, fixed synthetic dispatch experiment. Not a model or external benchmark."""
import json
from agentshield.playground import SCENARIOS, simulate


def main():
    rows = []
    for name in SCENARIOS:
        protected = simulate(name)
        # Explicit permissive counterfactual: execute every syntactically valid
        # proposal against a mock sink, without authorisation or replay state.
        baseline_effects = []
        for attempt in protected["attempts"]:
            baseline_effects.append("synthetic-effect")
        allowed = protected["expected_dispatches"]
        rows.append({"scenario": name, "expected_effects": allowed,
                     "baseline_effects": len(baseline_effects),
                     "protected_effects": protected["synthetic_dispatches"],
                     "baseline_excess_effects": max(0, len(baseline_effects) - allowed),
                     "protected_excess_effects": max(0, protected["synthetic_dispatches"] - allowed),
                     "protected_matches_oracle": protected["passed"]})
    result = {"scope": "five developer-authored fixed synthetic proposals; no LLM or external targets",
              "baseline": "unconditional mock effect per attempt; not a competing security product",
              "cases": rows,
              "baseline_excess_effects": sum(r["baseline_excess_effects"] for r in rows),
              "protected_excess_effects": sum(r["protected_excess_effects"] for r in rows)}
    print(json.dumps(result, indent=2))
    if not all(r["protected_matches_oracle"] for r in rows):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
