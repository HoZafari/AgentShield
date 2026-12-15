# Security policy

AgentShield is an Apache-2.0 security engineering reference implementation. The current experimental release line is 0.3.x; no version is warranted for production security use. Review the current main branch and associated CI evidence before evaluating.

## Responsible disclosure

Please use the repository's [private vulnerability reporting page](https://github.com/HoZafari/AgentShield/security/advisories/new) if available. If unavailable, open a public issue requesting a private contact channel without including exploit details, credentials, affected customer data or reproduction payloads. Do not publish sensitive findings before coordination. No response-time SLA or bug bounty is implied.

## Authorized evaluation

Use disposable infrastructure, synthetic fixtures and a pinned revision. Never expose the local playground to public traffic or connect it to live tools. Do not test third-party infrastructure without permission.

## Trust boundaries and known limitations

- Authentication and independent approval administration must be provided by trusted hosts.
- HMAC verification keys can mint proofs; protect and rotate keys.
- Local proof consumption is at-most-once authorization, not exactly-once external effects.
- PostgreSQL reference serializes one synthetic effect per approval, but is not integrated into default APIs or validated for enterprise HA.
- Model smoke experiments, formal abstractions and synthetic cases are not independent assessment.
- Distributed revocation, key rotation, role separation, audit retention and bypass resistance require deployment-specific verification.

See [review scope](docs/INDEPENDENT_REVIEW.md), [transactional boundary](docs/TRANSACTIONAL_SINK.md), and [roadmap](docs/ROADMAP.md).
