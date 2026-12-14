# Isolated lab deployment

The fixed-function container worker accepts one bounded JSON operation and performs a synthetic SHA-256 calculation. It never evaluates model-generated source or shell commands. Run bash scripts/test_sandbox.sh on a trusted Linux Docker host. The test uses no network, a read-only filesystem, a non-root identity, dropped capabilities, no-new-privileges and CPU/memory/PID limits. A container is not a hardened hostile-code sandbox; gVisor or microVM isolation, brokered inputs/outputs, hardened hosts and independent escape testing are required before executing untrusted third-party code.

The Helm chart deploys the existing demo HTTP API, not the new in-process ControlPlane as an authenticated remote service. It has no public Service or ingress, uses externally supplied demo credentials, a single replica, read-only root filesystem and default-deny network policy. A NetworkPolicy-capable CNI is required; API port-forwarding semantics are environment-dependent. The audit emptyDir is ephemeral and not suitable for durable evidence. The health endpoint is liveness only and does not prove credentials or dependencies are configured.

For a local cluster with the lab image imported, create a dedicated namespace, provision an existing secret with distinct high-entropy agent-key and reviewer-key entries using your approved secret workflow, then helm install lab deploy/helm --namespace YOUR_LAB_NAMESPACE. No external load balancer is created. Do not deploy to production. CI lints/renders templates and exercises Docker; it does not prove runtime Kubernetes enforcement, HA, disaster recovery or SLOs.

## Formal model

formal/Authority.tla abstracts atomic revocation and one-use dispatch. If TLC is installed, run java -cp tla2tools.jar tlc2.TLC -config formal/Authority.cfg formal/Authority.tla. The equivalent four-state Python reachability exercise is part of pytest. The TLA+ model assumes atomic dispatch and does not prove the actual Python implementation, real external effects or revocation races. In the actual reference ControlPlane, revocation can race with a dispatch already authorized. TLC itself is not executed by this workflow.
