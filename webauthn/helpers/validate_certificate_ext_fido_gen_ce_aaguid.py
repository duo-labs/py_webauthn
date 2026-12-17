from .exceptions import InvalidAttestationCertificate

# id-fido-gen-ce-aaguid
# https://www.w3.org/TR/webauthn-3/#sctn-packed-attestation-cert-requirements
ID_FIDO_GEN_CE_AAGUID = "1.3.6.1.4.1.45724.1.1.4"


def validate_certificate_ext_fido_gen_ce_aaguid(*, extension_value: bytes, aaguid: bytes) -> None:
    """Validate that an id-fido-gen-ce-aaguid extension's value is well-formed and matches the
    AAGUID in authenticator data

    The value must be the 16-byte AAGUID wrapped in a DER OCTET STRING (04 10 ...).

    Args:
        `extension_value`: The extension's extnValue, without the outer OCTET STRING that
          wraps every extnValue
        `aaguid`: The AAGUID from authenticator data

    Raises:
        `helpers.exceptions.InvalidAttestationCertificate` if the value is malformed or the
        AAGUIDs don't match
    """
    if len(extension_value) != 18 or extension_value[:2] != b"\x04\x10":
        raise InvalidAttestationCertificate(
            f"Certificate extension {ID_FIDO_GEN_CE_AAGUID} (id-fido-gen-ce-aaguid) value was not a DER-encoded 16-byte AAGUID"
        )

    cert_aaguid = extension_value[2:]
    if cert_aaguid != aaguid:
        raise InvalidAttestationCertificate(
            f'Certificate extension {ID_FIDO_GEN_CE_AAGUID} (id-fido-gen-ce-aaguid) AAGUID "{cert_aaguid.hex()}" did not match authenticator data AAGUID "{aaguid.hex()}"'
        )
