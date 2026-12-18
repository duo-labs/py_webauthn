"""
Constants and certificate builders shared by the attestation certificate tests. The certificates
are generated at test time, so they don't come from any real authenticator.
"""

import datetime
from typing import Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type import univ
from pyasn1_modules.rfc5280 import Certificate, TBSCertificate

# Arbitrary AAGUIDs
AAGUID = bytes.fromhex("f8a011f38c0a4d15800617111f9edc7d")
OTHER_AAGUID = bytes.fromhex("cb69481e8ff7403993ec0a2729a154a8")
# id-fido-gen-ce-aaguid
AAGUID_OID = x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")

NOW = datetime.datetime.now(datetime.timezone.utc)


def der_octet_string(value: bytes) -> bytes:
    """Wrap a short value in a DER OCTET STRING, as in an id-fido-gen-ce-aaguid extension"""
    return bytes([0x04, len(value)]) + value


def generate_root() -> Tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """Generate a self-signed root CA certificate and its key"""
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "py_webauthn Test Root")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - datetime.timedelta(days=1))
        .not_valid_after(NOW + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    return root_key, root_cert


def to_x509_v1(cert_der: bytes, issuer_key: ec.EllipticCurvePrivateKey) -> bytes:
    """Re-encode an ECDSA-SHA256-signed certificate as X.509 v1 and re-sign it with the issuer's
    key. cryptography can only build v3 certificates. v1 has no extensions, so they're dropped.
    """
    cert, _ = der_decode(cert_der, asn1Spec=Certificate())
    v3_tbs = cert["tbsCertificate"]
    v1_tbs = TBSCertificate()
    for name in (
        "serialNumber",
        "signature",
        "issuer",
        "validity",
        "subject",
        "subjectPublicKeyInfo",
    ):
        v1_tbs[name] = v3_tbs[name]
    v1_tbs["version"] = "v1"

    cert["tbsCertificate"] = v1_tbs
    cert["signature"] = univ.BitString.fromOctetString(
        issuer_key.sign(der_encode(v1_tbs), ec.ECDSA(hashes.SHA256()))
    )
    return der_encode(cert)
