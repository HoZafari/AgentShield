#!/usr/bin/env bash
set -euo pipefail
cluster=agentshield-ci
trap 'kind delete cluster --name "$cluster"' EXIT
kind create cluster --name "$cluster" --wait 120s
docker build -t agentshield:lab .
kind load docker-image agentshield:lab --name "$cluster"
kubectl create namespace agentshield-lab
kubectl label namespace agentshield-lab pod-security.kubernetes.io/enforce=restricted
agent="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
reviewer="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
kubectl -n agentshield-lab create secret generic agentshield-demo --from-literal=agent-key="$agent" --from-literal=reviewer-key="$reviewer"
helm install lab deploy/helm --namespace agentshield-lab --wait --timeout 120s
kubectl -n agentshield-lab rollout status deployment/lab-api --timeout=120s
kubectl -n agentshield-lab exec deployment/lab-api -- python -c 'import os, urllib.request; assert os.getuid()==10001; assert urllib.request.urlopen("http://127.0.0.1:8000/health").status==200; req=urllib.request.Request("http://127.0.0.1:8000/v1/monitor",headers={"Authorization":"Bearer "+os.environ["AGENTSHIELD_REVIEWER_KEY"]}); assert b"Audit integrity: valid" in urllib.request.urlopen(req).read()'
kubectl -n agentshield-lab delete pod -l app.kubernetes.io/instance=lab --wait=true
kubectl -n agentshield-lab rollout status deployment/lab-api --timeout=120s
kubectl -n agentshield-lab exec deployment/lab-api -- python -c 'import urllib.request; assert urllib.request.urlopen("http://127.0.0.1:8000/health").status==200'
echo "Restricted namespace deployment and pod replacement smoke test passed"
