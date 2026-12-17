"""Verify an OIDC token (Okta, Microsoft Entra ID, or any OIDC provider).

AgentShield needs to know who is acting: which human approved a call, and which
workload an agent runs as. Both arrive as OIDC JWTs. This module verifies one
against a provider's signing keys and the expected issuer and audience, and
returns its claims. It does not implement JWT itself; it wraps PyJWT so the
signature, expiry and claim checks are the library's, not ours.

Keys are supplied, not fetched. A deployment passes the provider's JWKS (the
JSON the provider serves at its ``jwks_uri``) or a resolver callback, so this
module makes no network calls and the key source is explicit. Only asymmetric
algorithms are accepted: a provider signs with a private key AgentShield never
holds.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import jwt
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

_ASYMMETRIC = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}


class IdentityError(Exception):
    """A token failed verification, or no key could be found for it."""


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    audience: str
    algorithms: tuple[str, ...] = ("RS256",)
    leeway_seconds: int = 30
    required_claims: tuple[str, ...] = ("exp", "iat", "iss", "aud")

    def __post_init__(self) -> None:
        if not self.issuer or not self.audience:
            raise ValueError("issuer and audience are required")
        bad = set(self.algorithms) - _ASYMMETRIC
        if bad:
            raise ValueError(f"only asymmetric algorithms are allowed, not {sorted(bad)}")


KeyResolver = Callable[[str | None], Any]


@dataclass
class OidcVerifier:
    config: OidcConfig
    jwks: dict[str, Any] | None = None
    key_resolver: KeyResolver | None = None
    _keys: dict[str, Any] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        if self.jwks is None and self.key_resolver is None:
            raise ValueError("provide a jwks document or a key_resolver")
        for key in (self.jwks or {}).get("keys", []):
            kid = key.get("kid")
            if kid:
                self._keys[kid] = _load_jwk(key)

    def verify(self, token: str) -> dict[str, Any]:
        """Return the token's verified claims, or raise :class:`IdentityError`."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise IdentityError(f"malformed token: {exc}") from exc
        if header.get("alg") not in self.config.algorithms:
            raise IdentityError(f"unexpected algorithm {header.get('alg')!r}")
        key = self._resolve(header.get("kid"))
        try:
            return dict(jwt.decode(
                token, key, algorithms=list(self.config.algorithms),
                audience=self.config.audience, issuer=self.config.issuer,
                leeway=self.config.leeway_seconds,
                options={"require": list(self.config.required_claims)},
            ))
        except jwt.InvalidTokenError as exc:
            raise IdentityError(str(exc)) from exc

    def _resolve(self, kid: str | None) -> Any:
        if self.key_resolver is not None:
            key = self.key_resolver(kid)
            if key is None:
                raise IdentityError(f"no key for kid {kid!r}")
            return key
        if kid is not None and kid in self._keys:
            return self._keys[kid]
        if kid is None and len(self._keys) == 1:
            return next(iter(self._keys.values()))
        raise IdentityError(f"no key for kid {kid!r}")


def _load_jwk(key: dict[str, Any]) -> Any:
    kty = key.get("kty")
    raw = json.dumps(key)
    if kty == "RSA":
        return RSAAlgorithm.from_jwk(raw)
    if kty == "EC":
        return ECAlgorithm.from_jwk(raw)
    raise IdentityError(f"unsupported key type {kty!r}")
