"""Check a freshly issued SPIRE leaf and possession of its private key in a disposable lab."""
from pathlib import Path
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from agentshield.authority import spiffe_identity


def main():
    directory = Path(sys.argv[1])
    trusted_bundle = Path(sys.argv[2])
    chain = x509.load_pem_x509_certificates((directory / "svid.0.pem").read_bytes())
    leaf = chain[0]
    ids = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)
    assert ids == ["spiffe://agentshield.test/agent/lab"]
    assert spiffe_identity(ids[0]) == ("agentshield.test", "/agent/lab")
    assert not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    key = serialization.load_pem_private_key((directory / "svid.0.key").read_bytes(), password=None)
    def public_bytes(pub):
        return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert public_bytes(key.public_key()) == public_bytes(leaf.public_key())
    with tempfile.TemporaryDirectory() as tmp:
        leaf_path = Path(tmp) / "leaf.pem"
        leaf_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        args = ["openssl", "verify", "-purpose", "sslclient", "-CAfile", str(trusted_bundle)]
        if len(chain) > 1:
            intermediates = Path(tmp) / "chain.pem"
            intermediates.write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in chain[1:]))
            args += ["-untrusted", str(intermediates)]
        subprocess.run(args + [str(leaf_path)], check=True)
    print("SPIRE Workload API issued exact registered SPIFFE ID; chain and key binding verified")


if __name__ == "__main__":
    main()
