import time

import pytest

from agentshield.authn import IdentityError, OidcConfig, OidcVerifier


def test_valid_token_returns_claims(oidc):
    claims = oidc.verifier.verify(oidc.sign(email="bob@acme.example", groups=["approvers"]))
    assert claims["email"] == "bob@acme.example"
    assert claims["groups"] == ["approvers"]


def test_expired_token_is_rejected(oidc):
    token = oidc.sign(exp=int(time.time()) - 120)
    with pytest.raises(IdentityError):
        oidc.verifier.verify(token)


def test_wrong_audience_is_rejected(oidc):
    with pytest.raises(IdentityError):
        oidc.verifier.verify(oidc.sign(aud="someone-else"))


def test_wrong_issuer_is_rejected(oidc):
    with pytest.raises(IdentityError):
        oidc.verifier.verify(oidc.sign(iss="https://evil.example/"))


def test_tampered_token_is_rejected(oidc):
    token = oidc.sign()
    head, body, sig = token.split(".")
    with pytest.raises(IdentityError):
        oidc.verifier.verify(f"{head}.{body}.{sig[:-4]}AAAA")


def test_unknown_kid_is_rejected(oidc):
    with pytest.raises(IdentityError):
        oidc.verifier.verify(oidc.sign(kid="rotated-away"))


def test_symmetric_algorithm_in_config_is_refused():
    with pytest.raises(ValueError):
        OidcConfig(issuer="i", audience="a", algorithms=("HS256",))


def test_a_token_with_an_unexpected_algorithm_is_rejected(oidc):
    # Even a validly-signed token must use an algorithm the verifier expects.
    hs = oidc.sign(alg="RS256")  # header says RS256
    verifier = OidcVerifier(OidcConfig(issuer="https://login.example/", audience="agentshield",
                                       algorithms=("ES256",)), jwks=oidc.jwks)
    with pytest.raises(IdentityError):
        verifier.verify(hs)


def test_missing_required_claim_is_rejected(oidc):
    # Drop exp by signing a token without it (PyJWT requires it on decode).
    import jwt as _jwt
    token = _jwt.encode({"iss": "https://login.example/", "aud": "agentshield",
                         "iat": int(time.time()), "email": "x@acme.example"},
                        oidc._pem, algorithm="RS256", headers={"kid": "k1"})
    with pytest.raises(IdentityError):
        oidc.verifier.verify(token)


def test_key_resolver_path(oidc):
    seen = {}

    def resolver(kid):
        seen["kid"] = kid
        return oidc.verifier._keys["k1"]

    verifier = OidcVerifier(oidc.config, key_resolver=resolver)
    assert verifier.verify(oidc.sign())["email"] == "alice@acme.example"
    assert seen["kid"] == "k1"


def test_verifier_needs_a_key_source():
    with pytest.raises(ValueError):
        OidcVerifier(OidcConfig(issuer="i", audience="a"))
