"""Reference identity/delegation policy. Authentication is a separate trust boundary."""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit


def spiffe_identity(uri: str) -> tuple[str, str]:
    """Strict local SPIFFE ID profile, not an X.509 or JWT-SVID validator."""
    if type(uri) is not str or len(uri) > 1024 or not uri.startswith("spiffe://"):
        raise ValueError("invalid SPIFFE ID")
    parsed = urlsplit(uri)
    domain = parsed.netloc
    path = parsed.path
    if (not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,253}", domain)
            or ".." in domain or domain.endswith(".")
            or any(not re.fullmatch(r"[A-Za-z0-9_.-]+", s) or s in {".", ".."}
                   for s in path.split("/")[1:])
            or not path.startswith("/") or parsed.query or parsed.fragment
            or uri != f"spiffe://{domain}{path}"):
        raise ValueError("invalid SPIFFE ID profile")
    return domain, path


@dataclass(frozen=True)
class Authority:
    grant_id: str
    tenant: str
    subject: str
    permissions: frozenset[tuple[str, str, str]]
    expires: int
    parent: str | None = None

    def __post_init__(self):
        spiffe_identity(self.subject)
        if any(type(x) is not str or not x or x.strip() != x or len(x) > 512
               for x in (self.grant_id, self.tenant)):
            raise ValueError("invalid grant identity")
        if type(self.expires) is not int or type(self.permissions) is not frozenset or not self.permissions:
            raise ValueError("invalid grant")
        for item in self.permissions:
            if type(item) is not tuple or len(item) != 3 or any(
                type(x) is not str or not x or x.strip() != x or "*" in x or len(x) > 512 for x in item
            ):
                raise ValueError("permissions must be exact tool/action/resource triples")


class AuthorityRegistry:
    """Trusted control plane only; caller identity must come from verified credentials.

    In-memory reference, no remote mutation API. Revocation is checked at decision
    time. A downstream side effect needs its own final-boundary enforcement.
    """
    def __init__(self, *, trust_domains: frozenset[str], max_depth: int = 4):
        if not trust_domains or type(max_depth) is not int or not 1 <= max_depth <= 16:
            raise ValueError("invalid trust policy")
        self._domains = frozenset(trust_domains)
        self._max_depth = max_depth
        self._grants: dict[str, Authority] = {}
        self._revoked: set[str] = set()
        self._lock = threading.RLock()

    def _chain(self, grant_id: str, now: int) -> list[Authority]:
        result = []
        while grant_id is not None:
            grant = self._grants.get(grant_id)
            if grant is None or grant_id in self._revoked or grant.expires <= now:
                raise PermissionError("missing, revoked or expired authority")
            result.append(grant)
            if len(result) > self._max_depth:
                raise PermissionError("delegation depth exceeded")
            grant_id = grant.parent
        return result

    def register_root(self, grant: Authority):
        with self._lock:
            if grant.parent is not None or grant.grant_id in self._grants:
                raise ValueError("invalid root or duplicate grant")
            if spiffe_identity(grant.subject)[0] not in self._domains or grant.expires <= int(time.time()):
                raise PermissionError("untrusted or expired root")
            self._grants[grant.grant_id] = grant

    def delegate(self, child: Authority, *, authenticated_delegator: str):
        with self._lock:
            now = int(time.time())
            if child.grant_id in self._grants or child.parent is None:
                raise ValueError("duplicate or missing parent")
            chain = self._chain(child.parent, now)
            parent = chain[0]
            if (len(chain) >= self._max_depth or parent.subject != authenticated_delegator
                    or child.tenant != parent.tenant
                    or spiffe_identity(child.subject)[0] != spiffe_identity(parent.subject)[0]
                    or not child.permissions <= parent.permissions
                    or not now < child.expires <= parent.expires):
                raise PermissionError("delegation exceeds parent authority")
            self._grants[child.grant_id] = child

    def revoke(self, grant_id: str):
        with self._lock:
            if grant_id not in self._grants:
                raise KeyError("unknown grant")
            self._revoked.add(grant_id)

    def require(self, grant_id: str, *, authenticated_subject: str, tenant: str,
                tool: str, action: str, resource: str) -> Authority:
        with self._lock:
            grant = self._chain(grant_id, int(time.time()))[0]
            if (grant.subject != authenticated_subject or grant.tenant != tenant
                    or (tool, action, resource) not in grant.permissions):
                raise PermissionError("operation outside delegated authority")
            return grant
