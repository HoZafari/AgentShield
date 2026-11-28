# Proof-Carrying Agent Actions (PCAA)

## Security objective

A tool executor must not trust an agent's claim that an action was approved. It
must receive a short-lived cryptographic proof binding the authenticated
subject and tenant to one exact tool, action, resource, input digest, policy
version, audience, and human approval. The executor verifies that proof and
atomically consumes its nonce before performing the side effect.

## Protocol

1. Authenticate the agent outside this module; never accept caller-supplied
   identity as authentication.
2. Canonicalise the exact tool arguments and calculate SHA-256 over the bytes
   the executor will actually execute.
3. Evaluate policy and obtain authenticated human approval for the exact
   approval_binding digest. Approval must not be a free-form boolean.
4. Issue a proof with a short TTL (default 60 seconds; hard maximum 300).
5. At the final execution boundary, verify signature, issuer, audience,
   subject, tenant, tool, action, resource, input digest, policy version,
   approval ID/digest, timestamps, and key ID.
6. Atomically consume the nonce in a durable replay store. Only after success
   may the executor perform the side effect.

## Envelope

The signed claims contain issuer, subject, tenant, audience, tool, action,
resource, input_digest, policy_version, approval_id, approval_digest, iat,
exp, and a cryptographically random nonce. The compact format is
v1.base64url-header.base64url-claims.signature. The header fixes HS256 and
AS-Action-Proof; algorithm negotiation is not accepted.

## Local demo

    pip install -e ".[dev]"
    python examples/proof_carrying_action.py
    pytest

Expected demo: first verification is allowed, second use is blocked as replay.

## Deployment requirements and limitations

- The reference signer uses HMAC-SHA256. Keep secrets in a KMS/HSM, separate
  issuer and executor trust domains, rotate keys by kid, and distribute
  verification keys through an authenticated channel. Asymmetric signatures
  such as Ed25519 are preferable where verifiers must not be able to mint proofs.
- SQLite provides transactional replay protection for a single durable
  database. Multi-region or horizontally scaled executors need a shared
  strongly consistent nonce service with atomic insert-if-absent semantics.
- The executor must recompute the input digest from the exact canonical
  execution payload; it must not trust an agent-supplied digest.
- The human approval workflow and identity provider are integration
  responsibilities. This module verifies the binding, not the human's identity.
- Consume the nonce immediately before the side effect. A crash after consume
  but before execution fails closed and may require a new approval/proof.
- Do not use this as a replacement for least privilege, policy evaluation,
  network egress controls, sandboxing, or independent audit.

## Threat cases covered by tests

Signature tampering, replay, expiry, future issue time, TTL extension,
wrong subject/tenant/audience/tool/action/resource/input digest/policy version,
approval substitution, weak key material, and key rotation.

## Architecture

```mermaid
flowchart LR
  A[Authenticated agent] --> B[Policy decision]
  B --> C[Human approval bound to digest]
  C --> D[Proof issuer / KMS]
  D --> E[Signed short-lived envelope]
  E --> F[Tool executor]
  F --> G[Verify signature and exact context]
  G --> H[Atomic nonce consume]
  H --> I[Execute exact payload]
  I --> J[Append-only audit sink]
  H -->|replay or invalid| K[Deny and alert]
```
