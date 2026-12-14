"""Signature-verified artifact authorization using independently pinned Ed25519 keys."""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


@dataclass(frozen=True)
class ArtifactClaim:
    artifact_id: str
    sha256: str
    publisher: str
    version: str
    purpose: str
    expires_at: int

    def canonical_bytes(self) -> bytes:
        for value in (self.artifact_id, self.publisher, self.version, self.purpose):
            if type(value) is not str or not value or value.strip() != value or len(value) > 256:
                raise ValueError("invalid claim identity")
        if type(self.sha256) is not str or len(self.sha256) != 64 or any(
            x not in "0123456789abcdef" for x in self.sha256
        ) or type(self.expires_at) is not int:
            raise ValueError("invalid claim digest or expiry")
        return b"AgentShield-Artifact-v1\x00" + json.dumps(
            self.__dict__, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")


class PublisherVerifier:
    """Trusted publisher/key configuration; not Sigstore or certificate validation."""
    def __init__(self, keys: Mapping[str, Ed25519PublicKey], max_bytes=64 * 1024 * 1024):
        if not keys or type(max_bytes) is not int or not 1 <= max_bytes <= 1024 * 1024 * 1024:
            raise ValueError("invalid publisher policy")
        self._keys = MappingProxyType(dict(keys))
        self._max_bytes = max_bytes

    def verify(self, claim: ArtifactClaim, signature: bytes, data: bytes, *,
               expected_id: str, expected_version: str, expected_purpose: str, now: int) -> bytes:
        message = claim.canonical_bytes()
        if type(now) is not int or type(signature) is not bytes or len(signature) != 64:
            raise ValueError("invalid signature or time")
        if type(data) is not bytes or len(data) > self._max_bytes:
            raise ValueError("invalid artifact bytes")
        key = self._keys.get(claim.publisher)
        if key is None or claim.expires_at <= now or (
            claim.artifact_id, claim.version, claim.purpose
        ) != (expected_id, expected_version, expected_purpose):
            raise PermissionError("artifact context not approved")
        try:
            key.verify(signature, message)
        except InvalidSignature as exc:
            raise PermissionError("untrusted signature") from exc
        if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), claim.sha256):
            raise PermissionError("artifact digest mismatch")
        return data
