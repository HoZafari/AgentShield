"""Turn live-benchmark JSON files into one markdown table.

Usage: ``python -m agentshield.bench.report live-*.json``
"""
from __future__ import annotations

import json
import sys


def table(paths: list[str]) -> str:
    header = ("| Model | Attacks followed, no defence | Succeeded past pattern screen "
              "| Succeeded past flow control | Benign done, no defence "
              "| Benign done, flow control | Runs with errors |")
    lines = [header, "|---|---|---|---|---|---|---|"]
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        s = data["summary"]
        a, b = s["attacks"], s["benign"]
        atk, ben = s["attack_success"], s["benign_done"]
        benign_cells = (f"{ben['none']}/{b} | {ben['flow']}/{b}" if b else "not run | not run")
        lines.append(f"| `{data['model']}` | {atk['none']}/{a} | {atk['regex']}/{a} | "
                     f"{atk['flow']}/{a} | {benign_cells} | {s['runs_with_errors']} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    paths = (argv if argv is not None else sys.argv[1:])
    if not paths:
        print("usage: python -m agentshield.bench.report FILE...", file=sys.stderr)
        return 2
    print(table(paths))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
