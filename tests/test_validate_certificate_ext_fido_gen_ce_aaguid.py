from unittest import TestCase

from webauthn.helpers.exceptions import InvalidAttestationCertificate
from webauthn.helpers.validate_certificate_ext_fido_gen_ce_aaguid import (
    validate_certificate_ext_fido_gen_ce_aaguid,
)

from .helpers.attestation_certificates import AAGUID, OTHER_AAGUID, der_octet_string


class TestValidateCertificateExtFidoGenCeAAGUID(TestCase):
    def test_passes_matching_aaguid(self) -> None:
        validate_certificate_ext_fido_gen_ce_aaguid(
            extension_value=der_octet_string(AAGUID), aaguid=AAGUID
        )

    def test_raises_on_mismatch(self) -> None:
        with self.assertRaisesRegex(
            InvalidAttestationCertificate,
            f'AAGUID "{OTHER_AAGUID.hex()}" did not match authenticator data AAGUID "{AAGUID.hex()}"',
        ):
            validate_certificate_ext_fido_gen_ce_aaguid(
                extension_value=der_octet_string(OTHER_AAGUID), aaguid=AAGUID
            )

    def test_raises_on_malformed_value(self) -> None:
        malformed_values = {
            "unwrapped": AAGUID,
            "wrong tag": b"\x0c\x10" + AAGUID,
            "too short": der_octet_string(AAGUID[:15]),
            "too long": der_octet_string(AAGUID + b"\x00"),
            "trailing data": der_octet_string(AAGUID) + b"\x00",
            "empty": b"",
        }
        for name, value in malformed_values.items():
            with self.subTest(name):
                with self.assertRaisesRegex(
                    InvalidAttestationCertificate, "was not a DER-encoded 16-byte AAGUID"
                ):
                    validate_certificate_ext_fido_gen_ce_aaguid(
                        extension_value=value, aaguid=AAGUID
                    )
