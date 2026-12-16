# ADR-002: Consume authority before dispatch

**Status:** Implemented reference; distributed fencing unresolved.

## Decision
Bind the exact immutable input and security context to a short-lived proof. Consume its nonce transactionally before invoking an allowlisted handler. Never retry a consumed grant automatically.

## Alternatives
Consume after execution (duplicate side effects under races); retry automatically (ambiguous outcomes); claim exactly-once execution (not justified across independent stores and external sinks).

## Consequences
A crash can strand a grant. Revocation can race with an already authorised external effect. Reconcile outcomes and use resource-level idempotency/fencing where supported. The TLC counterexample makes this limitation explicit. See [proof-carrying actions](../proof-carrying-actions.md) and [formal model](../MTLS_AND_FORMAL.md).
