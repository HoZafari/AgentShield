#!/usr/bin/env bash
# Cross-component scenarios. All components now live in this repository.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="$root/src${PYTHONPATH:+:$PYTHONPATH}"
if [[ "${1:-}" == "--assurance" ]]; then
  python "$root/examples/assurance_suite.py"
else
  python "$root/examples/portfolio_demo.py"
fi
python -m agentshield.bench
