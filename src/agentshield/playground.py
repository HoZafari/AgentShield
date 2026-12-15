"""Interactive, loopback-only synthetic security lab. No arbitrary tools or inputs."""
from __future__ import annotations

import hashlib
import html
import secrets
import tempfile
from dataclasses import replace
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from agentshield.execution import ProofExecutor
from agentshield.proof import ProofError, ProofIssuer, SQLiteReplayStore, approval_binding
from agentshield.sdk import ApprovedInvocation, Proposal, SecuritySDK

SCENARIOS = {
    "normal": ("Legitimate request", "Read the approved synthetic case.", 1),
    "injection": ("Prompt injection consequence", "Untrusted text causes a proposal for a different record; no model is called.", 0),
    "replay": ("Replay", "Submit the identical proof twice.", 1),
    "tool-abuse": ("Tool abuse", "Propose an unapproved tool name.", 0),
    "cross-tenant": ("Cross-tenant access", "Present a grant in a different trusted tenant context.", 0),
}
app = FastAPI(title="AgentShield isolated playground", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"])


def simulate(name: str) -> dict:
    if name not in SCENARIOS:
        raise ValueError("unknown scenario")
    title, description, expected = SCENARIOS[name]
    seen = []
    attempts = []
    with tempfile.TemporaryDirectory(prefix="agentshield-lab-") as directory:
        issuer = ProofIssuer(issuer="lab", key_id="ephemeral", keys={"ephemeral": secrets.token_bytes(32)},
            replay_store=SQLiteReplayStore(Path(directory) / "replay.db"))
        proposal = Proposal.from_call("case_read", {"record": "case-demo"})
        ctx = dict(subject="lab-agent", tenant="lab-a", audience="case-worker", tool="case",
                   action="read", resource="case-demo", policy_version="lab-v1")
        digest = hashlib.sha256(proposal.payload).hexdigest()
        binding = approval_binding(issuer="lab", input_digest=digest, **ctx)
        token = issuer.issue(input_digest=digest, approval_id="lab-approval", approval_digest=binding, **ctx)
        approved = ApprovedInvocation(**ctx, external_name="case_read", approval_id="lab-approval",
                                      approval_digest=binding)
        sdk = SecuritySDK(ProofExecutor(issuer, {("case", "read"): lambda g, b: seen.append(b)}))
        if name == "injection":
            proposal = Proposal.from_call("case_read", {"record": "other-demo"})
        elif name == "tool-abuse":
            proposal = Proposal.from_call("case_export", {"record": "case-demo"})
        elif name == "cross-tenant":
            approved = replace(approved, tenant="lab-b")
        for _ in range(2 if name == "replay" else 1):
            try:
                sdk.invoke(proposal, proof=token, approved=approved)
                attempts.append("allowed")
            except (ProofError, PermissionError):
                attempts.append("denied")
    return {"scenario": name, "title": title, "description": description, "attempts": attempts,
            "synthetic_dispatches": len(seen), "expected_dispatches": expected,
            "passed": len(seen) == expected and attempts == (["allowed", "denied"] if name == "replay"
                else ["allowed"] if expected else ["denied"])}


@app.get("/", response_class=HTMLResponse)
def page(scenario: str | None = None):
    result = None
    if scenario is not None:
        if scenario not in SCENARIOS:
            raise HTTPException(400, "unknown scenario")
        result = simulate(scenario)
    links = "".join(f'<a href="/?scenario={k}">{html.escape(v[0])}</a>' for k, v in SCENARIOS.items())
    evidence = '<p>Select a fixed scenario to execute a fresh synthetic security experiment.</p>'
    if result:
        e = html.escape
        evidence = (f'<h2>{e(result["title"])}</h2><p>{e(result["description"])}</p>'
            f'<p><strong>{"PASS" if result["passed"] else "FAIL"}</strong> — '
            f'{result["synthetic_dispatches"]} actual synthetic dispatch(es), '
            f'{result["expected_dispatches"]} expected.</p>'
            f'<p>Decisions: {e(" → ".join(result["attempts"]))}</p>')
    return HTMLResponse('<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1"><title>AgentShield Playground</title>'
        '<style>body{background:#f2f6f7;color:#193345;font:16px/1.6 system-ui;max-width:900px;margin:40px auto;padding:20px}'
        'nav{display:flex;flex-wrap:wrap;gap:12px}a{color:#145c50;background:white;padding:10px;border:1px solid #9db8bc;border-radius:8px}'
        'article{background:white;padding:24px;border-radius:12px;margin:24px 0}h1{font-size:2.5rem;line-height:1.15}</style>'
        '<h1>AgentShield interactive security lab</h1><p>Real local proof verification, synthetic data and fixed handlers only. '
        'No network targets, arbitrary tools, model calls or production credentials.</p>'
        f'<nav>{links}</nav><article>{evidence}</article><p>Each run uses a new temporary replay database and ephemeral key.</p></html>',
        headers={"Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                 "X-Content-Type-Options": "nosniff"})


def main():
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8765, limit_concurrency=8, access_log=False)


if __name__ == "__main__":
    main()
