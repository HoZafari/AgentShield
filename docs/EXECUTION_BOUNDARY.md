# Execution boundary

ProofExecutor connects the existing proof verifier to a trusted allowlist of handlers. It computes the digest from the exact immutable bytes passed to the handler, not a caller-supplied digest. Unknown handlers, altered payloads and replay are rejected before dispatch. Run pytest tests/test_execution.py.

The integration must authenticate identities and obtain the expected tenant, policy version and approval from trusted sources. Handlers must enforce resource ACLs. The HMAC verifier is a shared-secret trust boundary; do not distribute its keys to untrusted agents. A proof is consumed before invocation; errors and crashes are not automatically retried. This is at-most-once authorization, not exactly-once external execution.
