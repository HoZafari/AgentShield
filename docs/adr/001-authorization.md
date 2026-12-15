# ADR-001: Authority must be outside the model

**Status:** Implemented reference.

## Context
Model output and retrieved documents can contain instructions conflicting with access policy. A model's confidence cannot establish identity or permissions.

## Decision
Use exact tenant/subject/tool/action/resource scope, bounded delegation and risk signals that only restrict existing authority. Require trusted identity and telemetry inputs. Validate proof at dispatch, not at planning time.

## Alternatives
Prompt-only restrictions; broad tool permissions; probabilistic trust scores that grant new authority. These approaches do not provide a deterministic enforcement boundary.

## Consequences
Policy provisioning, independent authentication, approval administration and sink ACLs remain mandatory. The in-memory registry and PEM adapter are not distributed identity or revocation services. See [control plane](../CONTROL_PLANE.md) and [mTLS](../MTLS_AND_FORMAL.md).
