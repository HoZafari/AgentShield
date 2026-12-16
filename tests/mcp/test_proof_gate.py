from agentshield.mcp.proof_gate import authorize_mcp_tool_call, canonical_input_digest

class FakeVerifier:
    def __init__(self): self.calls=[]
    def verify_and_consume(self, token, **context):
        self.calls.append(context); return context

def args():
    return dict(subject="agent:ops",tenant="tenant-a",audience="mcp-gateway",
        server="payments-prod",tool="refund_invoice",
        arguments={"invoice_id":"INV-7","amount":25},
        policy_version="p-8",approval_id="human-88",approval_digest="b"*64)

def test_mcp_proof_binds_server_tool_and_arguments():
    v=FakeVerifier(); result=authorize_mcp_tool_call(v,"proof",**args())
    assert result["resource"] == "payments-prod"
    assert result["tool"] == "refund_invoice"
    assert result["action"] == "invoke"
    assert result["input_digest"] == canonical_input_digest({
        "server":"payments-prod","tool":"refund_invoice",
        "arguments":{"invoice_id":"INV-7","amount":25}})

def test_argument_substitution_changes_digest():
    a=args(); b=args(); b["arguments"]={"invoice_id":"INV-8","amount":25}
    assert canonical_input_digest({"args":a["arguments"]}) != canonical_input_digest({"args":b["arguments"]})

def test_missing_server_is_denied_before_verifier():
    v=FakeVerifier(); a=args(); a["server"]=""
    try: authorize_mcp_tool_call(v,"proof",**a)
    except ValueError: pass
    else: raise AssertionError("missing server must fail")
    assert not v.calls

def test_verifier_failure_propagates():
    class Deny:
        def verify_and_consume(self, token, **context): raise PermissionError("denied")
    try: authorize_mcp_tool_call(Deny(),"proof",**args())
    except PermissionError: pass
    else: raise AssertionError("denial must propagate")
