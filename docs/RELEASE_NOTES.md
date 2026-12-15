# Runtime validation milestone — release notes draft

Not a published GitHub Release or new version tag. Package version remains 0.3.0.

## Changes
- Proof-bound dispatch, cross-project demo and adversarial assurance harness.
- Scoped agent delegation, restrictive trust signals, signed artifact claims and SBOM.
- Local dashboard and reviewer-only audit status endpoint.
- mTLS peer checks, real SPIRE lab, gVisor worker, kind deployment and pod replacement.
- TLC safe-model check and expected revocation-race counterexample.
- Local Qwen model smoke experiment; unsafe and invalid output retained as evidence.
- Signed wheel provenance.

## Evidence
[Runtime PR #7](https://github.com/HoZafari/AgentShield/pull/7), [SPIRE PR #8](https://github.com/HoZafari/AgentShield/pull/8), [assurance run](https://github.com/HoZafari/AgentShield/actions/runs/49398200268).

## Compatibility and limitations
The demo API retains existing routes, adds a reviewer monitor, and is not suitable for public production exposure. New cryptography dependency; test installation in an isolated environment. No distributed HA, independent certification, complete benchmark comparison or patent claim.
