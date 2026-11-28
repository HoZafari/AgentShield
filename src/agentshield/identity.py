from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str
    roles: frozenset[str]


class IdentityRegistry:
    """In-memory demo registry. Store only digests, never plaintext API keys."""

    def __init__(self) -> None:
        self._keys: dict[str, tuple[str, frozenset[str]]] = {}

    @staticmethod
    def digest(api_key: str) -> str:
        return hashlib.sha256(api_key.encode("utf-8")).hexdigest()

    def register(self, agent_id: str, roles: set[str], api_key: str | None = None) -> str:
        key = api_key or secrets.token_urlsafe(32)
        self._keys[self.digest(key)] = (agent_id, frozenset(roles))
        return key

    def authenticate(self, api_key: str) -> AgentIdentity | None:
        candidate = self.digest(api_key)
        for stored_digest, (agent_id, roles) in self._keys.items():
            if hmac.compare_digest(candidate, stored_digest):
                return AgentIdentity(agent_id=agent_id, roles=roles)
        return None