# AgentShield SDK and interactive security playground

## Try it locally

```sh
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
python -m agentshield.playground
```

Open http://127.0.0.1:8765 and select a scenario. Each click creates an isolated temporary replay store, a fresh signing key and a fixed synthetic operation; the page displays the actual decisions and dispatch count. The injection case models the consequence of a manipulated proposal, not a live LLM attack. No arbitrary inputs, tool registry mutation, shell execution, cloud calls or external targets. Bind only to loopback; the service is not designed for public traffic.

## SDK contract

The host obtains a trusted ApprovedInvocation and a proof from independently enforced identity/policy/approval logic. The model supplies only a proposed external tool name and bounded flat string arguments. The SDK routes to ProofExecutor; changing arguments changes the signed digest. The sink must enforce resource ACLs and interpretation of arguments. Never expose the issuer to a model or mint grants just because a proposal arrived. The SDK does not implement approval administration or prevent a host from bypassing it.

```python
from agentshield.sdk import SecuritySDK, from_langchain, from_semantic_kernel

# executor, proof and approved are supplied by the trusted host.
sdk = SecuritySDK(executor)
proposal = from_langchain(message.tool_calls[0])
result = sdk.invoke(proposal, proof=proof, approved=approved)
# For Semantic Kernel: proposal = from_semantic_kernel(function_call_content)
```

This is a manual final-boundary adapter for LangChain tool-call records and Semantic Kernel FunctionCallContent. Disable automatic tool invocation and route every effect through the trusted sink. It can be called from a LangGraph node but does not implement a LangGraph middleware or guarantee graph-wide enforcement. The versioned compatibility workflow constructs actual framework objects without model credentials. The ordinary unit suite may skip optional frameworks if not installed. This is a package module, not a separate SDK distribution or published PyPI release.

## Threat model

Model proposals, framework call metadata and retrieved content are untrusted. Scope, approved resource, approval digest, proof and handler registration must come from trusted services. Replay protection relies on a shared durable store and honest clock. The local demo uses one SQLite file per run; no multi-region guarantees. Parser intentionally rejects nested or numeric arguments rather than silently coercing them. Framework adapters do not auto-execute tools.
