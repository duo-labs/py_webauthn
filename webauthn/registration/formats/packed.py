import hashlib
from typing import List, Optional

from cryptography.exceptions import InvalidSignature
from pyasn1.codec.ber.decoder import decode as ber_decode
from pyasn1_modules.rfc5280 import BasicConstraints, Certificate

from webauthn.helpers import (
    decode_credential_public_key,
    decoded_public_key_to_cryptography,
    parse_cbor,
    validate_certificate_chain,
    verify_signature,
)
from webauthn.helpers.exceptions import (
    InvalidAttestationCertificate,
    InvalidCertificateChain,
    InvalidRegistrationResponse,
)
from webauthn.helpers.load_cert_public_key import load_cert_public_key
from webauthn.helpers.structs import AttestationStatement
from webauthn.helpers.validate_certificate_ext_fido_gen_ce_aaguid import (
    ID_FIDO_GEN_CE_AAGUID,
    validate_certificate_ext_fido_gen_ce_aaguid,
)


def verify_packed(
    *,
    attestation_statement: AttestationStatement,
    attestation_object: bytes,
    client_data_json: bytes,
    credential_public_key: bytes,
    pem_root_certs_bytes: List[bytes],
    aaguid: bytes,
) -> bool:
    """Verify a "packed" attestation statement

    See https://www.w3.org/TR/webauthn-2/#sctn-packed-attestation
    """
    if not attestation_statement.sig:
        raise InvalidRegistrationResponse("Attestation statement was missing signature (Packed)")

    if not attestation_statement.alg:
        raise InvalidRegistrationResponse("Attestation statement was missing algorithm (Packed)")

    # Extract attStmt bytes from attestation_object
    attestation_dict = parse_cbor(attestation_object)
    authenticator_data_bytes = attestation_dict["authData"]

    # Generate a hash of client_data_json
    client_data_hash = hashlib.sha256()
    client_data_hash.update(client_data_json)
    client_data_hash_bytes = client_data_hash.digest()

    verification_data = b"".join(
        [
            authenticator_data_bytes,
            client_data_hash_bytes,
        ]
    )

    if attestation_statement.x5c:
        # Validate the certificate chain
        try:
            validate_certificate_chain(
                x5c=attestation_statement.x5c,
                pem_root_certs_bytes=pem_root_certs_bytes,
            )
        except InvalidCertificateChain as err:
            raise InvalidRegistrationResponse(f"{err} (Packed)")

        try:
            attestation_cert_pub_key = load_cert_public_key(attestation_statement.x5c[0])
        except Exception as exc:
            raise InvalidRegistrationResponse(
                "Could not parse attestation certificate public key. See __cause__ for more info (Packed)"
            ) from exc

        try:
            verify_signature(
                public_key=attestation_cert_pub_key,
                signature_alg=attestation_statement.alg,
                signature=attestation_statement.sig,
                data=verification_data,
            )
        except InvalidSignature:
            raise InvalidRegistrationResponse(
                "Could not verify attestation statement signature (Packed)"
            )

        # Verify that attestnCert meets the requirements in § 8.2.1 Packed Attestation Statement
        # Certificate Requirements.
        try:
            problem = _check_attestation_cert_requirements(
                attestation_statement.x5c[0], aaguid=aaguid
            )
        except Exception as exc:
            raise InvalidRegistrationResponse(
                "Could not parse attestation certificate. See __cause__ for more info (Packed)"
            ) from exc

        if problem:
            raise InvalidRegistrationResponse(f"{problem} (Packed)")
    else:
        # Self Attestation
        decoded_pub_key = decode_credential_public_key(credential_public_key)

        if decoded_pub_key.alg != attestation_statement.alg:
            raise InvalidRegistrationResponse(
                f"Credential public key alg {decoded_pub_key.alg} did not equal attestation statement alg {attestation_statement.alg}"
            )

        public_key = decoded_public_key_to_cryptography(decoded_pub_key)

        try:
            verify_signature(
                public_key=public_key,
                signature_alg=attestation_statement.alg,
                signature=attestation_statement.sig,
                data=verification_data,
            )
        except InvalidSignature:
            raise InvalidRegistrationResponse(
                "Could not verify attestation statement signature (Packed|Self)"
            )

    return True


def _check_attestation_cert_requirements(cert_bytes: bytes, *, aaguid: bytes) -> Optional[str]:
    """Return a description of the first way the DER attestation certificate violates
    https://www.w3.org/TR/webauthn-2/#sctn-packed-attestation-cert-requirements, or None.

    pyasn1 is used because some attestation certificates can't be loaded by cryptography (see
    `load_cert_public_key()`).
    """
    _OID_COUNTRY_NAME = (2, 5, 4, 6)
    _OID_ORGANIZATION_NAME = (2, 5, 4, 10)
    _OID_ORGANIZATIONAL_UNIT_NAME = (2, 5, 4, 11)
    _OID_COMMON_NAME = (2, 5, 4, 3)
    _OID_BASIC_CONSTRAINTS = (2, 5, 29, 19)
    _OID_FIDO_GEN_CE_AAGUID = tuple(int(arc) for arc in ID_FIDO_GEN_CE_AAGUID.split("."))

    cert, _ = ber_decode(cert_bytes, asn1Spec=Certificate())
    tbs_certificate = cert["tbsCertificate"]

    # Version MUST be set to 3 (which is indicated by an ASN.1 INTEGER with value 2).
    if int(tbs_certificate["version"]) != 2:
        return "Certificate version was not 3"

    # Subject field MUST be set to C, O, OU ("Authenticator Attestation") and CN
    subject_values: dict = {}
    for rdn in tbs_certificate["subject"]["rdnSequence"]:
        for attribute in rdn:
            value, _ = ber_decode(attribute["value"])
            subject_values.setdefault(tuple(attribute["type"]), []).append(str(value))

    for oid, name in (
        (_OID_COUNTRY_NAME, "C"),
        (_OID_ORGANIZATION_NAME, "O"),
        (_OID_ORGANIZATIONAL_UNIT_NAME, "OU"),
        (_OID_COMMON_NAME, "CN"),
    ):
        if not subject_values.get(oid):
            return f"Certificate subject was missing {name}"

    country_name = subject_values[_OID_COUNTRY_NAME]
    country_name_str = "".join(country_name)
    if len(country_name_str) != 2:
        return f'Certificate subject C "{country_name_str}" was not two-character ISO 3166 code'

    ou_name = subject_values[_OID_ORGANIZATIONAL_UNIT_NAME]
    ou_name_str = "".join(ou_name)
    if ou_name_str != "Authenticator Attestation":
        return f'Certificate subject OU "{ou_name_str}" was not "Authenticator Attestation"'

    extensions = tbs_certificate["extensions"]
    if extensions.hasValue():
        for extension in extensions:
            extn_id = tuple(extension["extnID"])

            # The Basic Constraints extension MUST have the CA component set to false
            if extn_id == _OID_BASIC_CONSTRAINTS:
                basic_constraints, _ = ber_decode(
                    bytes(extension["extnValue"]), asn1Spec=BasicConstraints()
                )
                if bool(basic_constraints["cA"]):
                    return "Certificate Basic Constraints CA was not False"

            # If attestnCert contains an extension with OID 1.3.6.1.4.1.45724.1.1.4
            # (id-fido-gen-ce-aaguid) verify that the value of this extension matches the aaguid
            # in authenticatorData. This extension MUST NOT be marked as critical.
            #
            # Every instance is checked, so a duplicate extension can't hide a mismatch
            elif extn_id == _OID_FIDO_GEN_CE_AAGUID:
                if bool(extension["critical"]):
                    return f"Certificate extension {ID_FIDO_GEN_CE_AAGUID} (id-fido-gen-ce-aaguid) was marked as critical"

                try:
                    validate_certificate_ext_fido_gen_ce_aaguid(
                        extension_value=bytes(extension["extnValue"]), aaguid=aaguid
                    )
                except InvalidAttestationCertificate as err:
                    return str(err)

    return None
