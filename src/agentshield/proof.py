"""Proof-carrying, single-use authorisation envelopes for agent actions."""
from __future__ import annotations
import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

class ProofError(ValueError):
    """Base class for invalid or unsafe action proofs."""
class ReplayError(ProofError):
    """The proof nonce has already been consumed."""
class ExpiredProofError(ProofError):
    """The proof is outside its permitted validity window."""

def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
def _b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
def _b64d(value: str) -> bytes:
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        if _b64e(decoded) != value:
            raise ProofError("non-canonical base64url component")
        return decoded
    except Exception as exc:
        raise ProofError("malformed base64url component") from exc
def _required_text(name: str, value: str, maximum: int = 512) -> None:
    if not isinstance(value, str) or not value or len(value) > maximum or value.strip() != value:
        raise ProofError(f"{name} must be a non-empty, trimmed string of at most {maximum} characters")

@dataclass(frozen=True, slots=True)
class ActionGrant:
    issuer: str
    subject: str
    tenant: str
    audience: str
    tool: str
    action: str
    resource: str
    input_digest: str
    policy_version: str
    approval_id: str
    approval_digest: str
    issued_at: int
    expires_at: int
    nonce: str
    key_id: str

def approval_binding(*, issuer: str, subject: str, tenant: str, audience: str,
                     tool: str, action: str, resource: str, input_digest: str,
                     policy_version: str) -> str:
    """Digest the exact action a human/policy approver must approve."""
    fields = {"issuer": issuer, "subject": subject, "tenant": tenant, "audience": audience,
              "tool": tool, "action": action, "resource": resource,
              "input_digest": input_digest, "policy_version": policy_version}
    for key, value in fields.items():
        _required_text(key, value)
    if len(input_digest) != 64 or any(c not in "0123456789abcdef" for c in input_digest):
        raise ProofError("input_digest must be a lowercase SHA-256 hex digest")
    return hashlib.sha256(_canonical(fields)).hexdigest()

class SQLiteReplayStore:
    """Atomic one-time nonce store. Use durable shared storage for multi-worker deployments."""
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if not self.path or self.path == ":memory:" or self.path.startswith("file:"):
            raise ProofError("in-memory replay stores are unsafe; use a durable SQLite file")
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS consumed_nonces "
                       "(nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, consumed_at INTEGER NOT NULL)")
    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        return db
    def consume(self, nonce: str, expires_at: int, now: int) -> None:
        with self._connect() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM consumed_nonces WHERE expires_at < ?", (now,))
                db.execute("INSERT INTO consumed_nonces(nonce, expires_at, consumed_at) VALUES (?, ?, ?)",
                           (nonce, expires_at, now))
                db.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                db.execute("ROLLBACK")
                raise ReplayError("proof nonce has already been consumed") from exc
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

class ProofIssuer:
    """Issue and verify short-lived, context-bound, single-use action proofs."""
    def __init__(self, *, issuer: str, key_id: str, keys: Mapping[str, bytes],
                 replay_store: SQLiteReplayStore, max_ttl_seconds: int = 120,
                 clock_skew_seconds: int = 5) -> None:
        _required_text("issuer", issuer); _required_text("key_id", key_id)
        if key_id not in keys or not isinstance(keys[key_id], bytes) or len(keys[key_id]) < 32:
            raise ProofError("active HMAC key must exist and contain at least 32 bytes")
        if not 1 <= max_ttl_seconds <= 300:
            raise ProofError("max_ttl_seconds must be between 1 and 300")
        if not 0 <= clock_skew_seconds <= 30:
            raise ProofError("clock_skew_seconds must be between 0 and 30")
        self.issuer, self.key_id, self.keys = issuer, key_id, dict(keys)
        self.replay_store = replay_store
        self.max_ttl_seconds, self.clock_skew_seconds = max_ttl_seconds, clock_skew_seconds

    def issue(self, *, subject: str, tenant: str, audience: str, tool: str, action: str,
              resource: str, input_digest: str, policy_version: str, approval_id: str,
              approval_digest: str, ttl_seconds: int = 60, now: int | None = None) -> str:
        current = int(time.time()) if now is None else int(now)
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= self.max_ttl_seconds:
            raise ProofError("requested TTL exceeds issuer policy")
        binding = approval_binding(issuer=self.issuer, subject=subject, tenant=tenant,
            audience=audience, tool=tool, action=action, resource=resource,
            input_digest=input_digest, policy_version=policy_version)
        if not hmac.compare_digest(binding, approval_digest):
            raise ProofError("approval digest does not bind this exact action")
        _required_text("approval_id", approval_id)
        claims = {"issuer": self.issuer, "subject": subject, "tenant": tenant,
            "audience": audience, "tool": tool, "action": action, "resource": resource,
            "input_digest": input_digest, "policy_version": policy_version,
            "approval_id": approval_id, "approval_digest": approval_digest,
            "iat": current, "exp": current + ttl_seconds, "nonce": secrets.token_urlsafe(24)}
        header = {"alg": "HS256", "typ": "AS-Action-Proof", "kid": self.key_id}
        h, p = _b64e(_canonical(header)), _b64e(_canonical(claims))
        signing_input = f"v1.{h}.{p}".encode("ascii")
        signature = hmac.new(self.keys[self.key_id], signing_input, hashlib.sha256).digest()
        return f"v1.{h}.{p}.{_b64e(signature)}"

    def verify_and_consume(self, token: str, *, subject: str, tenant: str, audience: str,
              tool: str, action: str, resource: str, input_digest: str, policy_version: str,
              approval_id: str, approval_digest: str, now: int | None = None) -> ActionGrant:
        if not isinstance(token, str) or len(token) > 8192:
            raise ProofError("token must be a string no longer than 8192 characters")
        parts = token.split(".")
        if len(parts) != 4 or parts[0] != "v1":
            raise ProofError("unsupported or malformed proof format")
        _, encoded_header, encoded_claims, encoded_signature = parts
        try:
            header = json.loads(_b64d(encoded_header))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProofError("invalid proof header encoding") from exc
        if not isinstance(header, dict) or set(header) != {"alg", "typ", "kid"}:
            raise ProofError("invalid proof header")
        if header["alg"] != "HS256" or header["typ"] != "AS-Action-Proof":
            raise ProofError("unsupported proof algorithm or type")
        kid = header["kid"]
        if not isinstance(kid, str) or kid not in self.keys:
            raise ProofError("unknown signing key")
        key = self.keys[kid]
        if not isinstance(key, bytes) or len(key) < 32:
            raise ProofError("configured signing key is invalid")
        signing_input = f"v1.{encoded_header}.{encoded_claims}".encode("ascii")
        expected_signature = hmac.new(key, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(expected_signature, _b64d(encoded_signature)):
            raise ProofError("invalid proof signature")
        try:
            claims = json.loads(_b64d(encoded_claims))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProofError("invalid proof claims encoding") from exc
        expected_keys = {"issuer", "subject", "tenant", "audience", "tool", "action",
            "resource", "input_digest", "policy_version", "approval_id", "approval_digest",
            "iat", "exp", "nonce"}
        if not isinstance(claims, dict) or set(claims) != expected_keys:
            raise ProofError("invalid proof claims")
        current = int(time.time()) if now is None else int(now)
        iat, exp = claims["iat"], claims["exp"]
        if type(iat) is not int or type(exp) is not int or exp <= iat:
            raise ProofError("invalid proof timestamps")
        if iat > current + self.clock_skew_seconds:
            raise ProofError("proof issued too far in the future")
        if current >= exp:
            raise ExpiredProofError("proof has expired")
        if exp - iat > self.max_ttl_seconds:
            raise ProofError("proof lifetime exceeds verifier policy")
        expected = {"issuer": self.issuer, "subject": subject, "tenant": tenant,
            "audience": audience, "tool": tool, "action": action, "resource": resource,
            "input_digest": input_digest, "policy_version": policy_version,
            "approval_id": approval_id, "approval_digest": approval_digest}
        for field, value in expected.items():
            if not isinstance(claims[field], str) or not hmac.compare_digest(
                claims[field].encode("utf-8"), value.encode("utf-8")
            ):
                raise ProofError(f"proof context mismatch: {field}")
        calculated = approval_binding(issuer=claims["issuer"], subject=claims["subject"],
            tenant=claims["tenant"], audience=claims["audience"], tool=claims["tool"],
            action=claims["action"], resource=claims["resource"],
            input_digest=claims["input_digest"], policy_version=claims["policy_version"])
        if not hmac.compare_digest(calculated, claims["approval_digest"]):
            raise ProofError("approval binding is invalid")
        nonce = claims["nonce"]
        _required_text("nonce", nonce, 128)
        self.replay_store.consume(nonce, exp, current)
        return ActionGrant(issuer=claims["issuer"], subject=claims["subject"],
            tenant=claims["tenant"], audience=claims["audience"], tool=claims["tool"],
            action=claims["action"], resource=claims["resource"],
            input_digest=claims["input_digest"], policy_version=claims["policy_version"],
            approval_id=claims["approval_id"], approval_digest=claims["approval_digest"],
            issued_at=iat, expires_at=exp, nonce=nonce, key_id=kid)


def canonical_input_digest(payload: Mapping[str, Any]) -> str:
    """SHA-256 of the canonical JSON encoding used by every proof gate."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
