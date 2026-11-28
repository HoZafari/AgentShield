# Security Policy

## Supported version

The `0.2.x` line is an experimental research MVP. Earlier versions should be upgraded to the latest `0.2.x` source before evaluation.

## Reporting a vulnerability

Do not open a public issue containing exploit details, credentials or sensitive data. Use GitHub's private security advisory mechanism for this repository when available.

## Safe use

- Use synthetic identities, resources and audit records.
- Test only systems you own or are explicitly authorised to assess.
- Do not expose the demo service to the public internet.
- Do not use this MVP as the sole control protecting production tools or data.
- Never commit API keys, customer data or proprietary logs.

## Known limitations

The demo registry, approval queue and policy configuration are in-memory. The local audit hash chain is tamper-evident but not immutable. Reviewer separation is a reference workflow, not an independently administered enterprise identity or approval system. See [the threat model](THREAT_MODEL.md) and [architecture notes](ARCHITECTURE.md).
