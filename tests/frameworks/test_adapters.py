"""Executed in the separate framework compatibility workflow."""
import pytest

from agentshield.sdk import Proposal, from_langchain, from_semantic_kernel


def test_langchain_real_message():
    messages = pytest.importorskip("langchain_core.messages")
    message = messages.AIMessage(content="", tool_calls=[
        {"name": "case_read", "args": {"record": "case-demo"}, "id": "call-1", "type": "tool_call"}
    ])
    assert from_langchain(message.tool_calls[0]) == Proposal.from_call("case_read", {"record": "case-demo"})


def test_semantic_kernel_real_message():
    contents = pytest.importorskip("semantic_kernel.contents")
    call = contents.FunctionCallContent(name="case_read", arguments='{"record":"case-demo"}', id="call-1")
    assert from_semantic_kernel(call) == Proposal.from_call("case_read", {"record": "case-demo"})
