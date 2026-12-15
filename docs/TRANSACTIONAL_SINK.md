# Transactional effect boundary: durable approval and revocation

This is a PostgreSQL-backed **reference experiment**, not an external-tool gateway or a production-certified service. It closes a narrow gap in the original in-memory control plane: revocation, exact approval validation and one synthetic effect share a database serialization boundary. The original APIs are unchanged; applications must explicitly adopt this component.

## Threat assumptions and authority

The host independently authenticates the subject and reviewer, provisions an immutable exact-action approval, and supplies trusted Scope. Only trusted administrators may call provision/revoke. The signer may issue multiple valid proofs but cannot create an effect without a matching durable approval. The reviewer is distinct from the subject; production roles and approval lifecycle must be enforced externally. The lab accepts one fixed operation and does not dispatch arbitrary code.

## Linearization and recovery

Execution checks the signed proof and consumes its nonce using the existing replay store, then acquires the approval row lock. It checks all context fields, digest, binding, expiry and revocation. A unique primary key allows one effect per approval even with distinct signed proofs. Revocation uses the same row lock. Under PostgreSQL READ COMMITTED, a revocation committed before acquisition prevents insertion. An effect committed first cannot be undone by later revocation. The clock is checked after lock acquisition, not at transaction start. An approval can expire between check and commit; the bound is at the decision point, not external effect completion.

The effect is an insert of synthetic metadata in the same transaction, not a cloud action. No promise of exactly-once external side effects. Proof consumption is a separate transaction: database failure can burn the proof. A connection loss during commit leaves an ambiguous result; reconcile by approval ID before issuing new authority. Database rollback, compromised administration, replicas with stale reads, split brain and malicious handlers are out of scope.

## Validation

The dedicated workflow starts a disposable PostgreSQL 17 service and tests missing approval, self-approval, distinct-proof concurrency (24 attempts), revocation across instances, tenant/payload substitution, expiry and serialized revocation. The regular unit suite skips these tests when the explicit disposable database DSN is absent. Never point tests at a real database.

## Production deployment gates

Separate DDL/admin/runtime roles, enforce row-level tenancy and secure TLS, pin images and dependencies, implement backup/restore and fencing tests, run multi-process and actual cluster failover experiments, integrate authenticated SPIRE identity, define SLOs and independent assessment. This reference does not implement those operational controls. No production service or private infrastructure was accessed.
