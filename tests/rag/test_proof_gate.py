from agentshield.rag.proof_gate import authorize_rag_operation, canonical_input_digest

class FakeVerifier:
    def __init__(self): self.calls = []
    def verify_and_consume(self, token, **context):
        self.calls.append((token, context)); return "verified-grant"

def args():
    return dict(subject="agent:search", tenant="tenant-a", audience="ragshield",
        operation="retrieve", collection="contracts", document_ids=["doc-1","doc-2"],
        query="termination clause", policy_version="p-3",
        approval_id="approval-1", approval_digest="a"*64)

def test_rag_gate_binds_tenant_collection_and_exact_query():
    verifier=FakeVerifier()
    assert authorize_rag_operation(verifier,"proof",**args()) == "verified-grant"
    context=verifier.calls[0][1]
    assert context["resource"] == "rag://tenant-a/contracts"
    assert context["tool"] == "agentshield.rag.documents"
    assert context["input_digest"] == canonical_input_digest({
        "operation":"retrieve","tenant":"tenant-a","collection":"contracts",
        "document_ids":["doc-1","doc-2"],"query":"termination clause"})

def test_query_change_changes_digest():
    a=args(); b=args(); b["query"]="payroll"
    assert canonical_input_digest({"q":a["query"]}) != canonical_input_digest({"q":b["query"]})

def test_empty_document_set_fails_closed():
    verifier=FakeVerifier(); a=args(); a["document_ids"]=[]
    try: authorize_rag_operation(verifier,"proof",**a)
    except ValueError: pass
    else: raise AssertionError("empty document set must be rejected")
    assert not verifier.calls

def test_unsupported_operation_fails_closed():
    verifier=FakeVerifier(); a=args(); a["operation"]="admin"
    try: authorize_rag_operation(verifier,"proof",**a)
    except ValueError: pass
    else: raise AssertionError("unsupported operation must be rejected")
    assert not verifier.calls
