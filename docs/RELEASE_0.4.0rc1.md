# AgentShield 0.4.0 release candidate 1

Public experimental engineering preview, not production certification. This version consolidates the verified proof-bound execution reference, scoped SDK, local playground, durable PostgreSQL synthetic approval boundary, research working papers and security assurance materials. The downloadable HTML lab performs independent browser-only Web Crypto checks with fixed synthetic inputs; no external tools, credentials or live infrastructure.

## Evidence and limits

- Existing PR #17: https://github.com/HoZafari/AgentShield/pull/17 (11 successful workflows).
- PostgreSQL tests: https://github.com/HoZafari/AgentShield/actions/runs/49577676796 (7 passed).
- Paired synthetic experiment: https://github.com/HoZafari/AgentShield/actions/runs/49577677020 (four excess mock effects in the permissive baseline, zero in the protected arm, five fixed cases).
- Separate LangChain and Semantic Kernel compatibility tests, SPIRE, TLC, kind and gVisor labs. None establish independent review, enterprise HA or comparative state-of-the-art performance.

## Try locally

Download playground.html and open it in a browser supporting Web Crypto in a secure context. The browser lab is educational and uses a separate in-memory proof format, not a trusted backend. Alternatively install the attached wheel in a disposable virtual environment and run `python -m agentshield.playground` at http://127.0.0.1:8765.

No real customer data or secrets. Do not expose the Python lab to public traffic. See SECURITY.md and docs/INDEPENDENT_REVIEW.md. Verify SHA256SUMS and the GitHub build attestation before installing. AI-assisted development; no independent endorsement or patent claim.
