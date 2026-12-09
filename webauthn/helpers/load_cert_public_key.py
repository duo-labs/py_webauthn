from typing import cast

from OpenSSL.crypto import FILETYPE_ASN1, _PublicKey, load_certificate


def load_cert_public_key(cert: bytes) -> _PublicKey:
    """Load the public key from a DER-encoded certificate

    pyOpenSSL is used instead of cryptography's x509 module because some authenticators ship
    certificates that cryptography refuses to load. For example, Samsung Pass' attestation
    certificate encodes explicit NULL parameters in its ECDSA signature AlgorithmIdentifier,
    which RFC 5758 forbids and cryptography >= 49.0.0 rejects with a ValueError.

    Args:
        `cert`: DER-encoded certificate bytes, like the first certificate in an attestation
        statement's x5c
    """
    cert_openssl = load_certificate(FILETYPE_ASN1, cert)
    # to_cryptography_key() is of type _Key which includes _PrivateKey types as well. But we
    # know this is the _PublicKey subset of _Key so help type checking understand that
    return cast(_PublicKey, cert_openssl.get_pubkey().to_cryptography_key())
