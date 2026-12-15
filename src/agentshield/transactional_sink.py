"""PostgreSQL reference boundary for a same-database synthetic effect.

The database transaction is the linearization point. This is intentionally not
an arbitrary external-tool executor. Identity and approval administration are
trusted host responsibilities; use independent database roles in deployments.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any

from agentshield.proof import ProofIssuer, approval_binding


DDL = """
CREATE TABLE IF NOT EXISTS as_lab_approval (
    id text PRIMARY KEY, subject text NOT NULL, reviewer text NOT NULL,
    tenant text NOT NULL, audience text NOT NULL, tool text NOT NULL,
    action text NOT NULL, resource text NOT NULL, policy_version text NOT NULL,
    payload_digest text NOT NULL, binding text NOT NULL,
    expires_at timestamptz NOT NULL, revoked boolean NOT NULL DEFAULT false,
    CHECK (subject <> reviewer)
);
CREATE TABLE IF NOT EXISTS as_lab_effect (
    approval_id text PRIMARY KEY REFERENCES as_lab_approval(id),
    tenant text NOT NULL, resource text NOT NULL, payload_digest text NOT NULL,
    committed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
"""


@dataclass(frozen=True, slots=True)
class Scope:
    approval_id: str
    subject: str
    tenant: str
    audience: str
    tool: str
    action: str
    resource: str
    policy_version: str

    def context(self) -> dict[str, str]:
        return {key: getattr(self, key) for key in
                ("subject", "tenant", "audience", "tool", "action", "resource", "policy_version")}


def _id(value: str) -> None:
    if (type(value) is not str or not value or len(value) > 256 or value.strip() != value
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ValueError("invalid bounded identity")


def _digest(payload: bytes) -> str:
    if type(payload) is not bytes or len(payload) > 16_384:
        raise ValueError("immutable bounded payload required")
    return hashlib.sha256(payload).hexdigest()


class TransactionalSink:
    """Fixed synthetic record insertion, with one effect per trusted approval.

    connect must open a new psycopg connection with default READ COMMITTED and
    autocommit disabled. The DSN and signer are trusted configuration. No
    untrusted callbacks run inside or outside the transaction.
    """

    def __init__(self, connect: Any, verifier: ProofIssuer):
        self._connect = connect
        self._verifier = verifier

    def initialise_lab(self) -> None:
        with self._connect() as db:
            db.execute(DDL)

    def provision(self, scope: Scope, *, authenticated_reviewer: str,
                  payload: bytes, ttl_seconds: int = 60) -> str:
        """Trusted administrative operation only, never expose to model/tool callers."""
        for value in (scope.approval_id, authenticated_reviewer, *scope.context().values()):
            _id(value)
        if authenticated_reviewer == scope.subject:
            raise PermissionError("self approval forbidden")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 300:
            raise ValueError("invalid approval lifetime")
        if (scope.tool, scope.action) != ("lab", "record"):
            raise PermissionError("only the fixed lab operation is supported")
        digest = _digest(payload)
        binding = approval_binding(issuer=self._verifier.issuer, input_digest=digest, **scope.context())
        with self._connect() as db:
            db.execute(
                """INSERT INTO as_lab_approval
                (id,subject,reviewer,tenant,audience,tool,action,resource,policy_version,
                 payload_digest,binding,expires_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,
                        clock_timestamp() + %s * interval '1 second')""",
                (scope.approval_id, scope.subject, authenticated_reviewer, scope.tenant,
                 scope.audience, scope.tool, scope.action, scope.resource, scope.policy_version,
                 digest, binding, ttl_seconds))
        return binding

    def revoke(self, approval_id: str) -> None:
        """Trusted admin only; shares the approval row lock with execution."""
        _id(approval_id)
        with self._connect() as db:
            result = db.execute("UPDATE as_lab_approval SET revoked=true WHERE id=%s", (approval_id,))
            if result.rowcount != 1:
                raise KeyError("unknown approval")

    def execute(self, token: str, *, scope: Scope, payload: bytes, binding: str) -> bool:
        """Return True only for a newly committed synthetic effect.

        A verified proof can be burned on DB failure; callers must reconcile.
        Multiple different proofs for one approval still permit only one effect.
        """
        digest = _digest(payload)
        if (scope.tool, scope.action) != ("lab", "record"):
            raise PermissionError("unsupported operation")
        grant = self._verifier.verify_and_consume(token, input_digest=digest,
            approval_id=scope.approval_id, approval_digest=binding, **scope.context())
        with self._connect() as db:
            db.execute("SET LOCAL lock_timeout = '5s'")
            db.execute("SET LOCAL statement_timeout = '10s'")
            row = db.execute(
                """SELECT subject,tenant,audience,tool,action,resource,policy_version,
                          payload_digest,binding,revoked,expires_at
                   FROM as_lab_approval WHERE id=%s FOR UPDATE""",
                (scope.approval_id,)).fetchone()
            expected = (*scope.context().values(), digest, binding)
            if row is None or row[9] or not all(
                    hmac.compare_digest(str(a).encode(), str(b).encode())
                    for a, b in zip(row[:9], expected, strict=True)):
                raise PermissionError("approval missing, revoked or mismatched")
            # Evaluate time AFTER acquiring the row lock; transaction start time is stale.
            fresh = db.execute("SELECT clock_timestamp() < LEAST(%s, to_timestamp(%s))",
                               (row[10], grant.expires_at)).fetchone()[0]
            if not fresh:
                raise PermissionError("approval expired")
            inserted = db.execute(
                """INSERT INTO as_lab_effect (approval_id,tenant,resource,payload_digest)
                   VALUES (%s,%s,%s,%s) ON CONFLICT (approval_id) DO NOTHING
                   RETURNING approval_id""",
                (scope.approval_id, scope.tenant, scope.resource, digest)).fetchone()
            if inserted is None:
                raise PermissionError("approval already used")
        return True
