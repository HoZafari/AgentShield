from __future__ import annotations

from agentshield.rag.models import Document, Principal


CLASSIFICATION_ORDER = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}


class RetrievalPolicy:
    """Tenant isolation and document classification enforcement."""

    def can_read(self, principal: Principal, document: Document) -> bool:
        identifiers = (principal.subject, principal.tenant_id, document.tenant_id, document.document_id)
        if any(not isinstance(value, str) or not value or value.strip() != value for value in identifiers):
            return False
        if principal.tenant_id != document.tenant_id:
            return False
        if document.classification not in CLASSIFICATION_ORDER:
            return False
        if document.classification in {"confidential", "restricted"}:
            return "sensitive_data_reader" in principal.roles
        return True

    def filter_documents(self, principal: Principal, documents: list[Document]) -> list[Document]:
        return [doc for doc in documents if self.can_read(principal, doc)]
