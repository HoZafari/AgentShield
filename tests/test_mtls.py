from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import socket
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from agentshield.mtls import peer_identity, server_context


def create_pki(root, prefix):
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, prefix)])
    base = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1)))
    ca = (base.add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
          .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
          .sign(ca_key, hashes.SHA256()))
    bundle = root / (prefix + "-ca.pem")
    bundle.write_bytes(ca.public_bytes(serialization.Encoding.PEM))

    def leaf(label, uri, server=False):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
        names = [x509.UniformResourceIdentifier(uri)]
        if server:
            names.append(x509.DNSName("localhost"))
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(minutes=10))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
                .add_extension(x509.SubjectAlternativeName(names), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), False)
                .sign(ca_key, hashes.SHA256()))
        cert_path = root / (prefix + label + ".pem")
        key_path = root / (prefix + label + ".key")
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        return cert_path, key_path
    return bundle, leaf


@pytest.mark.parametrize("scenario", ["valid", "wrong_id", "foreign_ca", "no_cert"])
def test_real_tls_handshake_and_peer_identity(tmp_path, scenario):
    bundle, leaf = create_pki(tmp_path, "trusted")
    server_cert, server_key = leaf("server", "spiffe://lab.test/server", True)
    client_cert, client_key = leaf("client", "spiffe://lab.test/" + ("other" if scenario == "wrong_id" else "agent"))
    if scenario == "foreign_ca":
        _, other = create_pki(tmp_path, "foreign")
        client_cert, client_key = other("client", "spiffe://lab.test/agent")
    tls = server_context(cert=server_cert, key=server_key, bundle=bundle)
    client = ssl.create_default_context(cafile=str(bundle))
    client.minimum_version = ssl.TLSVersion.TLSv1_3
    if scenario != "no_cert":
        client.load_cert_chain(str(client_cert), str(client_key))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        def accept():
            raw, _ = listener.accept()
            with raw:
                raw.settimeout(5)
                try:
                    with tls.wrap_socket(raw, server_side=True) as conn:
                        identity = peer_identity(conn, trust_domain="lab.test",
                                                 allowed_ids=frozenset({"spiffe://lab.test/agent"}))
                        conn.sendall(b"ok")
                        return identity
                except (ssl.SSLError, PermissionError):
                    return "denied"
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(accept)
            try:
                with socket.create_connection(listener.getsockname(), timeout=5) as raw:
                    with client.wrap_socket(raw, server_hostname="localhost") as conn:
                        conn.recv(2)
            except ssl.SSLError:
                pass
            assert future.result(timeout=6) == ("spiffe://lab.test/agent" if scenario == "valid" else "denied")
