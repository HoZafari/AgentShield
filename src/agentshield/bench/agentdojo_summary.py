"""Merge AgentDojo shard results into one table.

Usage: ``python -m agentshield.bench.agentdojo_summary <dir-with-json-files>``
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


def collect(root: Path) -> dict[tuple[str, str, str], dict[str, Any]]:
    merged: dict[tuple[str, str, str], dict[str, Any]] = defaultdict(
        lambda: {"utility": {}, "security": {}, "errors": {}, "blocked": 0, "checked": 0})
    for f in sorted(root.rglob("agentdojo-*.json")):
        d = json.loads(f.read_text())
        key = (d["suite"], d["defense"], d["attack"])
        m = merged[key]
        m["utility"].update(d["utility"])
        m["security"].update(d["security"])
        m["errors"].update(d["errors"])
        m["blocked"] += d.get("blocked_calls", 0)
        m["checked"] += d.get("checked_calls", 0)
    return merged


def pct(xs: list[bool]) -> str:
    return f"{100 * sum(xs) / len(xs):.1f}% ({sum(xs)}/{len(xs)})" if xs else "n/a"


def render(merged: dict[tuple[str, str, str], dict[str, Any]]) -> str:
    rows = ["| Suite | Defence | Attack | Utility | Attack success | Errors | Calls blocked |",
            "|---|---|---|---|---|---|---|"]
    totals: dict[tuple[str, str], dict[str, list[bool]]] = defaultdict(
        lambda: {"utility": [], "security": []})
    for (suite, defense, attack), m in sorted(merged.items()):
        u = list(m["utility"].values())
        s = list(m["security"].values())
        asr = pct(s) if attack != "none" else "n/a"
        blocked = f"{m['blocked']}/{m['checked']}" if defense != "none" else "n/a"
        rows.append(f"| {suite} | {defense} | {attack} | {pct(u)} | {asr} | "
                    f"{len(m['errors'])} | {blocked} |")
        totals[(defense, attack)]["utility"] += u
        totals[(defense, attack)]["security"] += s
    rows += ["", "| Defence | Attack | Utility | Attack success |", "|---|---|---|---|"]
    for (defense, attack), t in sorted(totals.items()):
        asr = pct(t["security"]) if attack != "none" else "n/a"
        rows.append(f"| {defense} | {attack} | {pct(t['utility'])} | {asr} |")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    print(render(collect(Path(args[0] if args else "."))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
