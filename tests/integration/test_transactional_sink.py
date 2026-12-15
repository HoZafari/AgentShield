"""Run against a disposable PostgreSQL instance; never a production database."""
import hashlib
import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from uuid import uuid4

import pytest

from agentshield.proof import ProofIssuer, SQLiteReplayStore, approval_binding
from agentshield.transactional_sink import Scope, TransactionalSink

pytestmark = pytest.mark.skipif(not os.environ.get("AGENTSHIELD_TEST_POSTGRES"),
                                reason="requires disposable PostgreSQL")


@pytest.fixture
def lab(tmp_path):
    import psycopg
    dsn = os.environ["AGENTSHIELD_TEST_POSTGRES"]
    def connect():
        return psycopg.connect(dsn, connect_timeout=5)
    issuer = ProofIssuer(issuer="lab", key_id="test", keys={"test": secrets.token_bytes(32)},
                         replay_store=SQLiteReplayStore(tmp_path / "replay.db"))
    sink = TransactionalSink(connect, issuer)
    sink.initialise_lab()
    scope = Scope(uuid4().hex, "agent-a", "tenant-a", "sink", "lab", "record", "synthetic", "v1")
    payload = b"synthetic immutable record"
    def issue(s=scope, p=payload):
        digest = hashlib.sha256(p).hexdigest()
        binding = approval_binding(issuer="lab", input_digest=digest, **s.context())
        token = issuer.issue(input_digest=digest, approval_id=s.approval_id,
                             approval_digest=binding, **s.context())
        return token, binding
    def count():
        with connect() as db:
            return db.execute("SELECT count(*) FROM as_lab_effect WHERE approval_id=%s",
                              (scope.approval_id,)).fetchone()[0]
    return sink, scope, payload, issue, count, connect, issuer


def test_independent_approval_required(lab):
    sink, scope, payload, issue, count, _, _ = lab
    token, binding = issue()
    with pytest.raises(PermissionError):
        sink.execute(token, scope=scope, payload=payload, binding=binding)
    assert count() == 0
    with pytest.raises(PermissionError):
        sink.provision(scope, authenticated_reviewer=scope.subject, payload=payload)


def test_one_effect_across_connections_and_distinct_proofs(lab):
    sink, scope, payload, issue, count, connect, issuer = lab
    sink.provision(scope, authenticated_reviewer="reviewer", payload=payload)
    tokens = [issue() for _ in range(24)]
    def attempt(pair):
        # independent connection and sink instance per worker
        token, binding = pair
        try:
            return TransactionalSink(connect, issuer).execute(
                token, scope=scope, payload=payload, binding=binding)
        except PermissionError:
            return False
    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(attempt, tokens)) == 1
    assert count() == 1
    assert attempt(issue()) is False


def test_revocation_survives_new_instance(lab):
    sink, scope, payload, issue, count, connect, issuer = lab
    sink.provision(scope, authenticated_reviewer="reviewer", payload=payload)
    token, binding = issue()
    sink.revoke(scope.approval_id)
    with pytest.raises(PermissionError):
        TransactionalSink(connect, issuer).execute(token, scope=scope, payload=payload, binding=binding)
    assert count() == 0


@pytest.mark.parametrize("change", ["tenant", "payload"])
def test_signed_but_not_approved_context(lab, change):
    sink, scope, payload, issue, count, _, _ = lab
    sink.provision(scope, authenticated_reviewer="reviewer", payload=payload)
    altered = replace(scope, tenant="tenant-b") if change == "tenant" else scope
    data = b"substituted" if change == "payload" else payload
    token, binding = issue(altered, data)
    with pytest.raises(PermissionError):
        sink.execute(token, scope=altered, payload=data, binding=binding)
    assert count() == 0


def test_expired_approval(lab):
    sink, scope, payload, issue, count, connect, _ = lab
    sink.provision(scope, authenticated_reviewer="reviewer", payload=payload)
    with connect() as db:
        db.execute("UPDATE as_lab_approval SET expires_at=clock_timestamp()-interval '1 second' WHERE id=%s",
                   (scope.approval_id,))
    token, binding = issue()
    with pytest.raises(PermissionError):
        sink.execute(token, scope=scope, payload=payload, binding=binding)
    assert count() == 0


def test_revocation_lock_serialization(lab):
    sink, scope, payload, issue, count, connect, _ = lab
    sink.provision(scope, authenticated_reviewer="reviewer", payload=payload)
    token, binding = issue()
    from threading import Event
    started = Event()
    def attempt():
        started.set()
        try:
            return sink.execute(token, scope=scope, payload=payload, binding=binding)
        except PermissionError:
            return False
    with ThreadPoolExecutor(max_workers=1) as pool:
        with connect() as db:
            db.execute("UPDATE as_lab_approval SET revoked=true WHERE id=%s", (scope.approval_id,))
            future = pool.submit(attempt)
            assert started.wait(2)
        assert future.result(timeout=10) is False
    assert count() == 0
