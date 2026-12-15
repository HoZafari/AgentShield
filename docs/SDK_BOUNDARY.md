# Secure proposal SDK

Treat every model response as untrusted data. The SDK parses a bounded UTF-8 JSON envelope, rejects duplicate keys, nonfinite numbers and extra fields, and snapshots the payload into immutable bytes. Identity, tenant, policy, approvals and proof issuance belong to the authenticated host application.

The adapter deliberately does not implement a permissive default authorizer. Wire the authorizer to independently verified approval and authority state, and the executor to ProofExecutor or ControlPlane with trusted context. A callback returning an arbitrary string is not a security control. The SDK never retries an ambiguous side effect.

Framework integration should route LangGraph nodes, LangChain tools and Semantic Kernel functions through the same boundary. Do not expose direct execution paths to the model. Framework-specific packages and end-to-end integration tests are not included in this revision.

The canonical JSON representation is Python-specific, not RFC 8785. Sign and verify the exact bytes produced by this boundary; do not reconstruct them in a different runtime. The tests use synthetic callbacks and do not establish production authorization.
