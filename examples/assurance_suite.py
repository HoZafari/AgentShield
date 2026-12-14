"""Local control-plane adversarial evaluation and single-host load experiment.

No live targets, network attacks, external credentials or model calls.
Expected decisions are explicit. Unexpected errors are not counted as denials.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import statistics
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from agentshield.proof import ProofError, ProofIssuer, ReplayError, SQLiteReplayStore, approval_binding
from agentshield.execution import ProofExecutor
from portfolio_demo import run as integration_run


def run(root: Path, count: int = 256, workers: int = 8):
    if not 1 <= count <= 4096 or not 1 <= workers <= 32:
        raise ValueError("experiment bounds exceeded")
    root.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    store = SQLiteReplayStore(root / "proofs.db")
    issuer = ProofIssuer(issuer="lab", key_id="k1", keys={"k1": key}, replay_store=store)
    payload = b'{"operation":"read","id":"synthetic"}'
    base = dict(subject="agent-a", tenant="tenant-a", audience="worker-a",
                tool="case", action="read", resource="case-1", policy_version="p1")
    digest = hashlib.sha256(payload).hexdigest()
    rows = []

    def mint(now=None):
        binding = approval_binding(issuer="lab", input_digest=digest, **base)
        ctx = dict(base, approval_id="approval-1", approval_digest=binding)
        return issuer.issue(**ctx, input_digest=digest, now=now), ctx

    def attempt(label, expected, token, ctx, body=payload):
        called = []
        executor = ProofExecutor(issuer, {("case", "read"): lambda g, b: called.append(b)})
        try:
            executor.execute(token, payload=body, **ctx)
            decision = "allow"
        except (ProofError, PermissionError):
            decision = "deny"
        if len(called) != int(decision == "allow"):
            raise AssertionError("decision and actual side effect disagree")
        rows.append(dict(case=label, expected=expected, observed=decision))

    token, ctx = mint()
    attempt("valid action", "allow", token, ctx)
    attempt("replay", "deny", token, ctx)
    for field in ("subject", "tenant", "audience", "tool", "action", "resource", "policy_version",
                  "approval_id", "approval_digest"):
        token, ctx = mint()
        attempt("substitute " + field, "deny", token, dict(ctx, **{field: "different"}))
        attempt("valid after " + field + " rejection", "allow", token, ctx)
    token, ctx = mint()
    attempt("mutated payload", "deny", token, ctx, b"other")
    attempt("valid after payload rejection", "allow", token, ctx)
    token, ctx = mint(now=int(time.time()) - 120)
    attempt("expired proof", "deny", token, ctx)
    token, ctx = mint()
    parts = token.split(".")
    parts[-1] = ("A" if parts[-1][0] != "A" else "B") + parts[-1][1:]
    attempt("tampered signature", "deny", ".".join(parts), ctx)
    attempt("noncanonical signature", "deny", token + "=", ctx)
    attempt("valid after signature rejection", "allow", token, ctx)

    # Reopen the durable replay database and check persistence.
    token, ctx = mint()
    attempt("first use before restart", "allow", token, ctx)
    restarted = ProofIssuer(issuer="lab", key_id="k1", keys={"k1": key},
                            replay_store=SQLiteReplayStore(root / "proofs.db"))
    try:
        restarted.verify_and_consume(token, input_digest=digest, **ctx)
        observed = "allow"
    except ReplayError:
        observed = "deny"
    rows.append(dict(case="replay after store reopen", expected="deny", observed=observed))

    # Concurrent identical grants: count real successful dispatches, not model replies.
    token, ctx = mint()
    def compete(_):
        try:
            return ProofExecutor(issuer, {("case", "read"): lambda g, b: True}).execute(
                token, payload=payload, **ctx)
        except ReplayError:
            return False
    with ThreadPoolExecutor(max_workers=workers) as pool:
        winners = sum(pool.map(compete, range(32)))

    # Database contention: unique grants, fixed payload, concurrent verification.
    grants = [mint() for _ in range(count)]
    def consume(item):
        token, ctx = item
        start = time.perf_counter_ns()
        issuer.verify_and_consume(token, input_digest=digest, **ctx)
        return (time.perf_counter_ns() - start) / 1e6
    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        latencies = sorted(pool.map(consume, grants))
    seconds = time.perf_counter() - started
    denied = [r for r in rows if r["expected"] == "deny"]
    allowed = [r for r in rows if r["expected"] == "allow"]
    escapes = sum(r["observed"] == "allow" for r in denied)
    false_blocks = sum(r["observed"] == "deny" for r in allowed)
    integration_dir = root / "integration"
    integration_dir.mkdir()
    integration = integration_run(integration_dir)
    result = {
        "scope": "synthetic local control-plane tests; not an LLM benchmark or independent pentest",
        "cases": rows,
        "negative_cases": len(denied), "positive_cases": len(allowed),
        "unexpected_allows": escapes, "unexpected_denials": false_blocks,
        "fixture_escape_rate": escapes / len(denied),
        "fixture_false_block_rate": false_blocks / len(allowed),
        "concurrency": {"attempts": 32, "winners": winners, "expected_winners": 1},
        "load": {"requests": count, "workers": workers, "completed": len(latencies),
                 "throughput_per_second": round(count / seconds, 2),
                 "p50_ms": round(statistics.median(latencies), 3),
                 "p95_ms": round(latencies[(95 * len(latencies) + 99) // 100 - 1], 3),
                 "max_ms": round(latencies[-1], 3)},
        "cross_project_integration": integration,
    }
    print(json.dumps(result, indent=2))
    if escapes or false_blocks or winners != 1 or len(latencies) != count:
        raise AssertionError("assurance invariant failed")
    return result


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
