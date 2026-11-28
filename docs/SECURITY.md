# Security Policy

## Supported version

The `0.1.x` line is an experimental research MVP.

## Reporting a vulnerability

Do not open a public issue containing exploit details, credentials or sensitive data. Contact the repository maintainer privately through the GitHub security advisory mechanism once enabled.

## Safe use

- Use synthetic identities, resources and audit records.
- Test only systems you own or are explicitly authorised to assess.
- Do not expose the demo service to the public internet.
- Do not use this MVP as the sole control protecting production tools or data.

## Known limitations

The demo registry, approval queue and policy configuration are in-memory. The local audit hash chain is tamper-evident but not immutable. See the threat model for further detail.