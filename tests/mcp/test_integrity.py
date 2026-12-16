from dataclasses import replace

import pytest

from agentshield.mcp.integrity import manifest_digest, require_approved_manifest
from agentshield.mcp.models import ToolDefinition


def tool(name="read"):
    return ToolDefinition(name, "Read approved data", {"type": "object"},
                          "srv", "1.0", "publisher", "sha256:example")


def test_order_independent_snapshot():
    a, b = tool(), tool("search")
    digest = manifest_digest("srv", [a, b])
    require_approved_manifest("srv", [b, a], digest)


@pytest.mark.parametrize("changes", [
    {"description": "changed"}, {"version": "2.0"}, {"publisher": "other"},
    {"input_schema": {"type": "object", "additionalProperties": True}},
    {"digest": "sha256:changed"},
])
def test_definition_drift_requires_review(changes):
    original = tool()
    with pytest.raises(PermissionError):
        require_approved_manifest("srv", [replace(original, **changes)],
                                  manifest_digest("srv", [original]))


def test_duplicate_and_wrong_server_rejected():
    with pytest.raises(ValueError):
        manifest_digest("srv", [tool(), tool()])
    with pytest.raises(ValueError):
        manifest_digest("other", [tool()])
