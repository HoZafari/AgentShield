#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="$(mktemp -d)"
trap 'rm -rf "$workspace"' EXIT
export PYTHONPATH="$root/src${PYTHONPATH:+:$PYTHONPATH}"
while read -r repo sha; do
  git init -q "$workspace/$repo"
  git -C "$workspace/$repo" fetch -q --depth=1 "https://github.com/HoZafari/$repo.git" "$sha"
  git -C "$workspace/$repo" checkout -q --detach FETCH_HEAD
  test "$(git -C "$workspace/$repo" rev-parse HEAD)" = "$sha"
  export PYTHONPATH="$workspace/$repo/src:$PYTHONPATH"
done < <(python -c 'import json,sys; print("\n".join(k+" "+v for k,v in json.load(open(sys.argv[1])).items()))' "$root/examples/portfolio-pins.json")
if [[ "${1:-}" == "--assurance" ]]; then
  python "$root/examples/assurance_suite.py"
else
  python "$root/examples/portfolio_demo.py"
fi
