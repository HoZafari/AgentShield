"""Information-flow control for agent tool calls."""
from agentshield.flow.guard import (
    ApprovalRequired,
    Decision,
    FlowGuard,
    FlowViolation,
    Verdict,
)
from agentshield.flow.labels import Confidentiality, Integrity, Label, Labeled, Source
from agentshield.flow.mandate import Grant
from agentshield.flow.policy import FlowPolicy, OutputSpec, SinkSpec, ToolSpec

__all__ = [
    "ApprovalRequired", "Confidentiality", "Decision", "FlowGuard", "FlowPolicy",
    "FlowViolation", "Grant", "Integrity", "Label", "Labeled", "OutputSpec", "SinkSpec",
    "Source", "ToolSpec", "Verdict",
]
