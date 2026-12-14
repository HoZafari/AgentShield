# Identity-aware control plane (reference)

The authority registry implements exact capability triples, same-tenant and same-trust-domain delegation, expiry attenuation, bounded depth and ancestor revocation. A SPIFFE identifier parser is not an SVID validator: integrate an authenticated workload identity adapter (SPIRE/Workload API, verified peer certificate and trust bundle). Do not accept identity or telemetry directly from model output or arbitrary HTTP headers.

The risk gate can deny or require review; it cannot grant authority denied by base policy. The ControlPlane composes these decisions with the existing proof-bound execution boundary. It is an in-process reference, not a publicly exposed service. It has no durable grant registry, distributed revocation or transactional binding of revocation to external side effects. An independently administered approval service and final sink enforcement remain required.

Tests: pytest tests/test_authority.py.
