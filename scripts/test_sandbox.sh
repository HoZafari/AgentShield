#!/usr/bin/env bash
set -euo pipefail
image=agentshield:lab
docker build -t "$image" .
flags=(--rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 32 --memory 128m --cpus 0.5 --user 10001:10001)
output="$(printf '%s' '{"operation":"sha256","data":"demo"}' | docker run "${flags[@]}" "$image" python -m agentshield.sandbox_worker)"
python -c 'import json,sys,hashlib; assert json.loads(sys.argv[1])["digest"] == hashlib.sha256(b"demo").hexdigest()' "$output"
if printf '%s' '{"operation":"shell","data":"demo"}' | docker run "${flags[@]}" "$image" python -m agentshield.sandbox_worker; then
  echo "unexpected operation allowed" >&2
  exit 1
fi
docker run "${flags[@]}" "$image" python -c 'import pathlib,socket; assert set(pathlib.Path("/sys/class/net").iterdir()) == {pathlib.Path("/sys/class/net/lo")}; assert socket.if_nameindex() == [(1,"lo")]'
echo "sandbox fixture, unauthorized operation rejection and network namespace checks passed"
