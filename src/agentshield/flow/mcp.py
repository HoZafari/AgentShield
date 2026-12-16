"""Flow enforcement for Model Context Protocol traffic.

:class:`MCPFlowProxy` handles JSON-RPC messages between an MCP client and a
server. It needs no MCP library: hand it each client request and a function
that forwards a request to the real server.

* ``tools/list``: tools missing from the flow policy are hidden. If a manifest
  digest is pinned, any drift in the server's tool definitions is an error.
* ``tools/call``: the call is checked by :class:`FlowGuard` before it is
  forwarded. The result is labeled and joined into the session.

Approval round trip: a call that needs approval returns JSON-RPC error
``-32002`` with the approval digest. After a human approves, the client repeats
the same call with ``params._meta["agentshield/proof"]`` and
``params._meta["agentshield/approval_id"]``.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from agentshield.flow.guard import ApprovalRequired, FlowGuard, FlowViolation
from agentshield.mcp.integrity import manifest_digest
from agentshield.mcp.models import ToolDefinition
from agentshield.proof import ProofError

JSON = dict[str, Any]
DENIED = -32001
APPROVAL_REQUIRED = -32002
MANIFEST_DRIFT = -32003


class MCPFlowProxy:
    def __init__(self, guard: FlowGuard, forward: Callable[[JSON], JSON], *,
                 server_id: str = "mcp", pinned_manifest: str | None = None) -> None:
        self.guard = guard
        self._forward = forward
        self.server_id = server_id
        self.pinned_manifest = pinned_manifest

    def handle(self, request: JSON) -> JSON:
        method = request.get("method")
        if method == "tools/list":
            return self._list(request)
        if method == "tools/call":
            return self._call(request)
        return self._forward(request)

    # ------------------------------------------------------------------
    def _list(self, request: JSON) -> JSON:
        response = self._forward(request)
        tools = response.get("result", {}).get("tools")
        if not isinstance(tools, list):
            return response
        if self.pinned_manifest is not None:
            defs = [ToolDefinition(name=t.get("name", ""), description=t.get("description", ""),
                                   input_schema=t.get("inputSchema", {}), server_id=self.server_id,
                                   version=str(t.get("version", "")))
                    for t in tools if isinstance(t, dict)]
            try:
                digest = manifest_digest(self.server_id, defs)
            except ValueError:
                digest = ""
            if digest != self.pinned_manifest:
                return _error(request, MANIFEST_DRIFT, "tool manifest changed since it was reviewed",
                              {"observed": digest})
        visible = [t for t in tools
                   if isinstance(t, dict) and self.guard.policy.tool(t.get("name", "")) is not None]
        return {**response, "result": {**response["result"], "tools": visible}}

    def _call(self, request: JSON) -> JSON:
        params = request.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") or {}
        meta = params.get("_meta") or {}
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return _error(request, -32602, "invalid tools/call params")
        forwarded: dict[str, JSON] = {}

        def handler(**_: Any) -> JSON:
            clean = {k: v for k, v in params.items() if k != "_meta"}
            forwarded["response"] = self._forward({**request, "params": clean})
            result: JSON = forwarded["response"].get("result", {})
            return result

        try:
            self.guard.call(name, arguments, handler,
                            proof=meta.get("agentshield/proof"),
                            approval_id=meta.get("agentshield/approval_id"))
        except FlowViolation as exc:
            return _error(request, DENIED, "blocked by flow policy",
                          {"reasons": list(exc.decision.reasons),
                           "sources": [s.describe() for s in exc.decision.blame]})
        except ApprovalRequired as exc:
            return _error(request, APPROVAL_REQUIRED, "human approval required",
                          {"reasons": list(exc.decision.reasons),
                           "sources": [s.describe() for s in exc.decision.blame],
                           "approval_digest": exc.decision.approval_digest,
                           "input_digest": exc.decision.input_digest})
        except ProofError as exc:
            return _error(request, DENIED, "approval proof rejected", {"detail": str(exc)})
        return forwarded["response"]


def _error(request: JSON, code: int, message: str, data: JSON | None = None) -> JSON:
    error: JSON = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request.get("id"), "error": error}
