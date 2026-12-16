from __future__ import annotations

from agentshield.rag.detection import ContentRiskScanner
from agentshield.rag.models import Document, Principal, QueryDecision, RetrievalResult, ThreatLevel
from agentshield.rag.policy import RetrievalPolicy


class RAGSecurityEngine:
    """Security reference pipeline; retrieval is injected by the host application.

    Authorization happens before content is returned to the caller. Untrusted
    documents are labelled and scanned; suspicious documents are withheld by
    default rather than silently placed into a model context.
    """

    WEIGHTS = {
        ThreatLevel.LOW: 10,
        ThreatLevel.MEDIUM: 20,
        ThreatLevel.HIGH: 40,
        ThreatLevel.CRITICAL: 60,
    }

    def __init__(self, policy: RetrievalPolicy | None = None, scanner: ContentRiskScanner | None = None,
                 block_threshold: int = 40) -> None:
        if not 1 <= block_threshold <= 100:
            raise ValueError("block_threshold must be between 1 and 100")
        self.policy = policy or RetrievalPolicy()
        self.scanner = scanner or ContentRiskScanner()
        self.block_threshold = block_threshold

    def evaluate_retrieval(self, principal: Principal, candidates: list[Document]) -> QueryDecision:
        authorised = self.policy.filter_documents(principal, candidates)
        findings_all = []
        results = []
        for document in authorised:
            findings = self.scanner.scan(document.text)
            findings_all.extend(findings)
            score = min(100, sum(self.WEIGHTS[item.severity] for item in findings))
            # Untrusted documents with high-risk instructions are quarantined.
            if any(f.severity == ThreatLevel.CRITICAL for f in findings) or (not document.trusted and score >= self.block_threshold):
                continue
            results.append(RetrievalResult(
                document_id=document.document_id,
                text=document.text,
                tenant_id=document.tenant_id,
                classification=document.classification,
                trust_status="trusted" if document.trusted else "untrusted_scanned",
                findings=findings,
            ))
        total_score = min(100, sum(self.WEIGHTS[item.severity] for item in findings_all))
        return QueryDecision(
            allowed=bool(results) or not candidates,
            reason="retrieval_filtered" if len(results) != len(candidates) else "retrieval_permitted",
            results=tuple(results),
            findings=tuple(findings_all),
            risk_score=total_score,
        )
