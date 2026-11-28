# Changelog

All notable changes to AgentShield are documented here.

## 0.2.0 — Security model hardening

- Moved operation risk classification into server-side policy; client-supplied risk is rejected.
- Made unclassified operations fail closed into the critical approval tier.
- Added a distinct reviewer identity and role for high/critical approvals.
- Prevented an agent from approving its own request.
- Added tests for client risk tampering, fail-closed classification, independent approval and malformed audit records.
- Updated setup guidance, threat model and security limitations.

## 0.1.0 — Initial research MVP

- Added agent API-key identity registry.
- Added deny-by-default tool/action policy evaluation.
- Added high-risk approval queue.
- Added FastAPI authorization and audit endpoints.
- Added local hash-chained JSONL audit log, Docker files, CI workflow and baseline tests.
