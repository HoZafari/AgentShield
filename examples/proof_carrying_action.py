"""Runnable local demonstration: issue, verify, then reject replay."""
import hashlib
import tempfile
from pathlib import Path
from agentshield.proof import ProofIssuer, ReplayError, SQLiteReplayStore, approval_binding

payload = b'{"amount":10,"currency":"EUR"}'
digest = hashlib.sha256(payload).hexdigest()
claims = {"issuer":"agentshield","subject":"agent:billing","tenant":"tenant-a",
    "audience":"mcp://payments","tool":"payments.refund","action":"refund",
    "resource":"invoice:INV-42","input_digest":digest,"policy_version":"policy-7"}
approval = approval_binding(**claims)
with tempfile.TemporaryDirectory() as directory:
    authority = ProofIssuer(issuer="agentshield", key_id="demo-key",
        keys={"demo-key":b"D"*32},
        replay_store=SQLiteReplayStore(Path(directory)/"replay.sqlite3"))
    args = {k:v for k,v in claims.items() if k != "issuer"}
    token = authority.issue(**args, approval_id="human-approval-001", approval_digest=approval)
    grant = authority.verify_and_consume(token, **args,
        approval_id="human-approval-001", approval_digest=approval)
    print(f"ALLOWED once: {grant.tool} -> {grant.resource}")
    try:
        authority.verify_and_consume(token, **args,
            approval_id="human-approval-001", approval_digest=approval)
    except ReplayError:
        print("BLOCKED replay: nonce already consumed")
