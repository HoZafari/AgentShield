"""Pin reviewed MCP manifests against unexpected definition changes."""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict
from typing import Iterable

from agentshield.mcp.models import ToolDefinition


def manifest_digest(server_id: str, tools: Iterable[ToolDefinition]) -> str:
    if not isinstance(server_id, str) or not server_id or server_id.strip() != server_id:
        raise ValueError("invalid server identity")
    records = []
    names = set()
    for tool in tools:
        if len(records) >= 1024:
            raise ValueError("too many tools")
        if (tool.server_id != server_id or not isinstance(tool.name, str)
                or not tool.name or tool.name.strip() != tool.name or tool.name in names):
            raise ValueError("invalid or duplicate tool identity")
        names.add(tool.name)
        records.append(asdict(tool))
    if not records:
        raise ValueError("empty manifest")
    raw = json.dumps({"server_id": server_id, "tools": sorted(records, key=lambda x: x["name"])},
                     sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                     allow_nan=False).encode("ascii")
    if len(raw) > 4_000_000:
        raise ValueError("manifest exceeds size limit")
    return hashlib.sha256(b"MCP-GUARDIAN-MANIFEST-V1\x00" + raw).hexdigest()


def require_approved_manifest(server_id: str, tools: Iterable[ToolDefinition],
                              approved_digest: str) -> None:
    if (type(approved_digest) is not str or len(approved_digest) != 64
            or any(c not in "0123456789abcdef" for c in approved_digest)):
        raise ValueError("invalid approved digest")
    if not hmac.compare_digest(manifest_digest(server_id, tools), approved_digest):
        raise PermissionError("manifest drift requires review")
