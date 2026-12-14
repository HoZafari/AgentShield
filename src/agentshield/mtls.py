"""Verified TLS peer identity adapter, for a single configured trust domain.

The TLS stack validates the chain, possession of the private key and clientAuth.
Call peer_identity only on an established socket created by the trusted context.
This is a PEM trust-bundle adapter, not an automatic SPIRE Workload API client.
"""
from __future__ import annotations

import ssl
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from agentshield.authority import spiffe_identity


def server_context(*, cert: Path, key: Path, bundle: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(cert), str(key))
    context.load_verify_locations(cafile=str(bundle))
    context.verify_mode = ssl.CERT_REQUIRED
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    return context


def peer_identity(connection: ssl.SSLSocket, *, trust_domain: str,
                  allowed_ids: frozenset[str]) -> str:
    if not isinstance(connection, ssl.SSLSocket) or connection.context.verify_mode != ssl.CERT_REQUIRED:
        raise PermissionError("verified TLS peer required")
    if connection.version() is None:
        raise PermissionError("TLS handshake required")
    der = connection.getpeercert(binary_form=True)
    if not der:
        raise PermissionError("peer certificate required")
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        basic = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        usage = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    except x509.ExtensionNotFound as exc:
        raise PermissionError("required SVID leaf extensions missing") from exc
    ids = san.get_values_for_type(x509.UniformResourceIdentifier)
    if basic.ca or not usage.digital_signature or usage.key_cert_sign or len(ids) != 1:
        raise PermissionError("invalid SVID leaf profile")
    try:
        domain, _ = spiffe_identity(ids[0])
    except ValueError as exc:
        raise PermissionError("invalid peer SPIFFE ID") from exc
    if domain != trust_domain or ids[0] not in allowed_ids:
        raise PermissionError("peer not authorized")
    return ids[0]
