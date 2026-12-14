#!/usr/bin/env bash
# Run only on a disposable Linux CI runner; no production SPIRE sockets or credentials.
set -euo pipefail
umask 077
root="$(mktemp -d)"
server_pid=""
agent_pid=""
cleanup() {
  if [[ -n "$agent_pid" ]]; then kill "$agent_pid" 2>/dev/null || true; fi
  if [[ -n "$server_pid" ]]; then kill "$server_pid" 2>/dev/null || true; fi
  wait 2>/dev/null || true
  rm -rf "$root"
}
trap cleanup EXIT
curl -fsSL --retry 3 https://github.com/spiffe/spire/releases/download/v1.16.0/spire-1.16.0-linux-amd64-musl.tar.gz -o "$root/spire.tar.gz"
echo "7bcf5e167151a1fc58293768462b44e155ba8784214582aefa6adf18c633d1d5  $root/spire.tar.gz" | sha256sum -c -
tar -xzf "$root/spire.tar.gz" -C "$root"
bin="$root/spire-1.16.0/bin"
mkdir -p "$root/server" "$root/agent" "$root/identity"
cat > "$root/server.conf" <<EOF
server {
  bind_address = "127.0.0.1"
  bind_port = "18081"
  socket_path = "$root/server/api.sock"
  trust_domain = "agentshield.test"
  data_dir = "$root/server"
  log_level = "WARN"
}
plugins {
  DataStore "sql" {
    plugin_data {
      database_type = "sqlite3"
      connection_string = "$root/server/db.sqlite"
    }
  }
  NodeAttestor "join_token" { plugin_data = {} }
  KeyManager "memory" { plugin_data = {} }
}
EOF
"$bin/spire-server" run -config "$root/server.conf" > "$root/server.log" 2>&1 &
server_pid=$!
for i in $(seq 1 40); do "$bin/spire-server" healthcheck -socketPath "$root/server/api.sock" >/dev/null 2>&1 && break; sleep 1; done
"$bin/spire-server" healthcheck -socketPath "$root/server/api.sock"
"$bin/spire-server" bundle show -socketPath "$root/server/api.sock" -format pem > "$root/trust.pem"
test -s "$root/trust.pem"
token="$("$bin/spire-server" token generate -socketPath "$root/server/api.sock" -spiffeID spiffe://agentshield.test/spire/agent/lab | awk '/^Token:/{print $2}')"
test -n "$token"
echo "::add-mask::$token"
cat > "$root/agent.conf" <<EOF
agent {
  data_dir = "$root/agent"
  server_address = "127.0.0.1"
  server_port = "18081"
  socket_path = "$root/agent/api.sock"
  trust_domain = "agentshield.test"
  trust_bundle_path = "$root/trust.pem"
  log_level = "WARN"
}
plugins {
  NodeAttestor "join_token" { plugin_data = {} }
  KeyManager "memory" { plugin_data = {} }
  WorkloadAttestor "unix" { plugin_data = {} }
}
EOF
"$bin/spire-agent" run -config "$root/agent.conf" -joinToken "$token" > "$root/agent.log" 2>&1 &
agent_pid=$!
unset token
for i in $(seq 1 40); do "$bin/spire-agent" healthcheck -socketPath "$root/agent/api.sock" >/dev/null 2>&1 && break; sleep 1; done
"$bin/spire-agent" healthcheck -socketPath "$root/agent/api.sock"
"$bin/spire-server" entry create -socketPath "$root/server/api.sock" -parentID spiffe://agentshield.test/spire/agent/lab -spiffeID spiffe://agentshield.test/agent/lab -selector "unix:uid:$(id -u)"
for i in $(seq 1 20); do
  timeout 10 "$bin/spire-agent" api fetch x509 -socketPath "$root/agent/api.sock" -write "$root/identity/" > "$root/fetch.log" 2>&1 && break
  sleep 1
done
test -s "$root/identity/svid.0.pem"
test -s "$root/identity/svid.0.key"
python scripts/verify_spire_identity.py "$root/identity" "$root/trust.pem"
