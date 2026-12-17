import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from agentshield.authn import OidcConfig, OidcVerifier

ISSUER = "https://login.example/"
AUDIENCE = "agentshield"


class _Oidc:
    def __init__(self) -> None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        jwk = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
        jwk.update({"kid": "k1", "use": "sig", "alg": "RS256"})
        self.jwks = {"keys": [jwk]}
        self.config = OidcConfig(issuer=ISSUER, audience=AUDIENCE)
        self.verifier = OidcVerifier(self.config, jwks=self.jwks)

    def sign(self, *, kid: str = "k1", alg: str = "RS256", **claims: object) -> str:
        now = int(time.time())
        payload = {"iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + 300,
                   "email": "alice@acme.example", **claims}
        return jwt.encode(payload, self._pem, algorithm=alg, headers={"kid": kid})


@pytest.fixture
def oidc() -> _Oidc:
    return _Oidc()
