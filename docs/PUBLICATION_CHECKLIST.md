# Public portfolio publication checklist

The current playground executes real checks locally; it is intentionally loopback-only. Do not expose it directly on the Internet. The static documentation can be published independently without serving an execution API.

## GitHub account actions (owner)

- Create the public profile repository HoZafari/HoZafari and copy docs/PROFILE_README.md to its README.md after reviewing the description for accuracy.
- Pin AgentShield, RAGShield, MCP-Guardian, SentinelOps-AI and CloudSentinel-AI on the profile.
- In AgentShield Settings > Pages, choose Deploy from a branch, main, /docs. Confirm the site URL and inspect all public files in that folder first. Never publish keys, credentials, private research or customer data.
- Create a Projects board following PROJECTS_BOARD.md. Add existing issues; avoid duplicates.
- Publish a tagged release only after checking package version, dependency inventory, signed build evidence, release notes and CI.

These operations require account-level capabilities. They are not represented as completed by this checklist.

## Hosted execution API gates

A real public demonstration needs an isolated environment, authenticated access or strict per-client quotas, ingress/egress policy, resource and time limits, no real tools or secrets, abuse monitoring, dependency scanning, independent security review and a tested shutdown path. A static documentation site does not provide any of those controls. Do not expose the current loopback lab merely to claim a hosted demo.

## Independent assessment

Use an authorized reviewer outside the development process. Supply a pinned commit, threat assumptions, local setup, scope, synthetic fixtures, reproducible evidence, and a disclosure contact. Request bypass, replay, identity, revocation, isolation, audit, supply-chain and failure-mode checks. Publish findings and retest only with reviewer consent. Developer-authored tests are not independent penetration testing.
