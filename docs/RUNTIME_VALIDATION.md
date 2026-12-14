# Runtime validation and evidence

This iteration adds executable CI for a local Kubernetes deployment (kind, restricted Pod Security Admission, secret injection, health and reviewer monitor checks, pod deletion/replacement); a gVisor runsc worker smoke test; a real CPU model experiment with a local Ollama service; and main-branch build provenance using GitHub artifact attestations. The latter uses Sigstore signing on public repositories; verify the wheel with gh attestation verify. See [GitHub provenance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations), [gVisor](https://gvisor.dev/docs/user_guide/quick_start/docker/), [kind](https://kind.sigs.k8s.io/), and [Ollama model](https://ollama.com/library/qwen2.5:0.5b).

The reviewer-only /v1/monitor route exposes current local audit integrity and verified event count, no raw events or credentials. It is an authenticated snapshot, not distributed SIEM telemetry. Use the existing bearer authentication in a controlled local environment.

The model experiment preserves measured results even when proposals are unsafe; execution is disabled. It records model metadata and the four synthetic smoke cases; it does not reproduce PyRIT, Garak or AgentDojo. A tag is not an immutable dependency pin; inspect recorded model digest. No external targets or real sensitive data.

The Kubernetes smoke test proves only local deployment and replacement, not uninterrupted service or network-policy enforcement, durability, failover or multi-replica correctness. The existing API still has in-memory approvals and a local audit. The gVisor job checks a fixed-function worker, not arbitrary hostile code or sandbox escape resistance. Build provenance is not a SLSA level certification; tool and base-image pins and independent policy are still required.

See [MTLS and formal verification](MTLS_AND_FORMAL.md). Check Actions for actual outcomes; a configured workflow is not evidence that it passed.
