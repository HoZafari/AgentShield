from agentshield.rag.detection import ContentRiskScanner
from agentshield.rag.engine import RAGSecurityEngine
from agentshield.rag.models import Document, Principal

SECRET = "AKIA1234567890ABCDEF"


def test_findings_do_not_echo_secret_or_context():
    findings = ContentRiskScanner().scan("private context " + SECRET)
    assert findings
    assert all(f.evidence == "pattern_detected" for f in findings)
    assert SECRET not in repr(findings)


def test_trusted_document_cannot_bypass_critical_credential_detection():
    doc = Document("d", "bank", "owner", SECRET, trusted=True)
    decision = RAGSecurityEngine().evaluate_retrieval(Principal("agent", "bank"), [doc])
    assert not decision.allowed
    assert not decision.results
    assert SECRET not in repr(decision)


def test_repetition_does_not_create_unbounded_findings():
    findings = ContentRiskScanner().scan(("person@example.com " * 1000))
    assert len(findings) == 1
