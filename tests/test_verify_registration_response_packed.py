from unittest import TestCase
import datetime
import hashlib
import json
import struct
from typing import Optional
import warnings

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, encode_cbor
from webauthn.helpers.exceptions import InvalidRegistrationResponse
from webauthn.helpers.structs import AttestationFormat
from webauthn import verify_registration_response

from .helpers.attestation_certificates import (
    AAGUID_OID,
    OTHER_AAGUID,
    der_octet_string,
    to_x509_v1,
)

# The AAGUID in the authenticator data that _verify() builds
CERT_REQUIREMENTS_AAGUID = bytes(16)


class TestVerifyRegistrationResponsePacked(TestCase):
    def test_verify_attestation_from_yubikey_firefox(self) -> None:
        credential = """{
            "id": "syGQPDZRUYdb4m3rdWeyPaIMYlbmydGp1TP_33vE_lqJ3PHNyTd0iKsnKr5WjnCcBzcesZrDEfB_RBLFzU3k4w",
            "rawId": "syGQPDZRUYdb4m3rdWeyPaIMYlbmydGp1TP_33vE_lqJ3PHNyTd0iKsnKr5WjnCcBzcesZrDEfB_RBLFzU3k4w",
            "response": {
                "attestationObject": "o2NmbXRmcGFja2VkZ2F0dFN0bXSjY2FsZyZjc2lnWEcwRQIhAOfrFlQpbavT6dJeTDJSCDzYSYPjBDHli2-syT2c1IiKAiAx5gQ2z5cHjdQX-jEHTb7JcjfQoVSW8fXszF5ihSgeOGN4NWOBWQLBMIICvTCCAaWgAwIBAgIEKudiYzANBgkqhkiG9w0BAQsFADAuMSwwKgYDVQQDEyNZdWJpY28gVTJGIFJvb3QgQ0EgU2VyaWFsIDQ1NzIwMDYzMTAgFw0xNDA4MDEwMDAwMDBaGA8yMDUwMDkwNDAwMDAwMFowbjELMAkGA1UEBhMCU0UxEjAQBgNVBAoMCVl1YmljbyBBQjEiMCAGA1UECwwZQXV0aGVudGljYXRvciBBdHRlc3RhdGlvbjEnMCUGA1UEAwweWXViaWNvIFUyRiBFRSBTZXJpYWwgNzE5ODA3MDc1MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKgOGXmBD2Z4R_xCqJVRXhL8Jr45rHjsyFykhb1USGozZENOZ3cdovf5Ke8fj2rxi5tJGn_VnW4_6iQzKdIaeP6NsMGowIgYJKwYBBAGCxAoCBBUxLjMuNi4xLjQuMS40MTQ4Mi4xLjEwEwYLKwYBBAGC5RwCAQEEBAMCBDAwIQYLKwYBBAGC5RwBAQQEEgQQbUS6m_bsLkm5MAyP6SDLczAMBgNVHRMBAf8EAjAAMA0GCSqGSIb3DQEBCwUAA4IBAQByV9A83MPhFWmEkNb4DvlbUwcjc9nmRzJjKxHc3HeK7GvVkm0H4XucVDB4jeMvTke0WHb_jFUiApvpOHh5VyMx5ydwFoKKcRs5x0_WwSWL0eTZ5WbVcHkDR9pSNcA_D_5AsUKOBcbpF5nkdVRxaQHuuIuwV4k1iK2IqtMNcU8vL6w21U261xCcWwJ6sMq4zzVO8QCKCQhsoIaWrwz828GDmPzfAjFsJiLJXuYivdHACkeJ5KHMt0mjVLpfJ2BCML7_rgbmvwL7wBW80VHfNdcKmKjkLcpEiPzwcQQhiN_qHV90t-p4iyr5xRSpurlP5zic2hlRkLKxMH2_kRjhqSn4aGF1dGhEYXRhWMRJlg3liA6MaHQ0Fw9kdmBbj-SuuaKGMseZXPO6gx2XY0UAAAA0bUS6m_bsLkm5MAyP6SDLcwBAsyGQPDZRUYdb4m3rdWeyPaIMYlbmydGp1TP_33vE_lqJ3PHNyTd0iKsnKr5WjnCcBzcesZrDEfB_RBLFzU3k46UBAgMmIAEhWCBAX_i3O3DvBnkGq_uLNk_PeAX5WwO_MIxBp0mhX6Lw7yJYIOW-1-Fch829McWvRUYAHTWZTx5IycKSGECL1UzUaK_8",
                "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiOExCQ2lPWTNxMWNCWkhGQVd0UzRBWlpDaHpHcGh5NjdsSzdJNzB6S2k0eUM3cGdyUTJQY2g3bkFqTGsxd3E5Z3Jlc2hJQXNXMkFqaWJoWGpqSTBUbVEiLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9"
            },
            "type": "public-key",
            "clientExtensionResults": {},
            "transports": [
                "nfc",
                "usb"
            ]
        }"""
        challenge = base64url_to_bytes(
            "8LBCiOY3q1cBZHFAWtS4AZZChzGphy67lK7I70zKi4yC7pgrQ2Pch7nAjLk1wq9greshIAsW2AjibhXjjI0TmQ"
        )
        rp_id = "localhost"
        expected_origin = "http://localhost:5000"

        verification = verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_origin=expected_origin,
            expected_rp_id=rp_id,
        )

        assert verification.fmt == AttestationFormat.PACKED
        assert verification.credential_id == base64url_to_bytes(
            "syGQPDZRUYdb4m3rdWeyPaIMYlbmydGp1TP_33vE_lqJ3PHNyTd0iKsnKr5WjnCcBzcesZrDEfB_RBLFzU3k4w"
        )

    def test_verify_attestation_with_okp_public_key(self) -> None:
        credential = """{
            "id": "WlHiMqH6UhUs-d43z-aGlE3nsXuEOQpa9P9pwpqb4tmvtBMBfGvAV2wUrqBCDENjkkxd6kIRzZQKcluyOFlyW_vXVZSAEgod1xj-1QmFpuwyBVnlkQGefRbmUjbEt5iE4q3tdjy65EWIekO0SNjCQx3LxIJMzi25fgUkI9Y-gg0",
            "rawId": "WlHiMqH6UhUs-d43z-aGlE3nsXuEOQpa9P9pwpqb4tmvtBMBfGvAV2wUrqBCDENjkkxd6kIRzZQKcluyOFlyW_vXVZSAEgod1xj-1QmFpuwyBVnlkQGefRbmUjbEt5iE4q3tdjy65EWIekO0SNjCQx3LxIJMzi25fgUkI9Y-gg0",
            "response": {
                "attestationObject": "o2NmbXRmcGFja2VkZ2F0dFN0bXSjY2FsZyZjc2lnWEcwRQIgB3c0BvOsyJut14wj4XVWxXliicWZMZLDNF621Zz7h_8CIQCIOqRyWOazVhqlBrD-HL-83KWAvGZRgvW-4A9SE8BLFWN4NWOBWQLBMIICvTCCAaWgAwIBAgIEK_F8eDANBgkqhkiG9w0BAQsFADAuMSwwKgYDVQQDEyNZdWJpY28gVTJGIFJvb3QgQ0EgU2VyaWFsIDQ1NzIwMDYzMTAgFw0xNDA4MDEwMDAwMDBaGA8yMDUwMDkwNDAwMDAwMFowbjELMAkGA1UEBhMCU0UxEjAQBgNVBAoMCVl1YmljbyBBQjEiMCAGA1UECwwZQXV0aGVudGljYXRvciBBdHRlc3RhdGlvbjEnMCUGA1UEAwweWXViaWNvIFUyRiBFRSBTZXJpYWwgNzM3MjQ2MzI4MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdMLHhCPIcS6bSPJZWGb8cECuTN8H13fVha8Ek5nt-pI8vrSflxb59Vp4bDQlH8jzXj3oW1ZwUDjHC6EnGWB5i6NsMGowIgYJKwYBBAGCxAoCBBUxLjMuNi4xLjQuMS40MTQ4Mi4xLjcwEwYLKwYBBAGC5RwCAQEEBAMCAiQwIQYLKwYBBAGC5RwBAQQEEgQQxe9V_62aS5-1gK3rr-Am0DAMBgNVHRMBAf8EAjAAMA0GCSqGSIb3DQEBCwUAA4IBAQCLbpN2nXhNbunZANJxAn_Cd-S4JuZsObnUiLnLLS0FPWa01TY8F7oJ8bE-aFa4kTe6NQQfi8-yiZrQ8N-JL4f7gNdQPSrH-r3iFd4SvroDe1jaJO4J9LeiFjmRdcVa-5cqNF4G1fPCofvw9W4lKnObuPakr0x_icdVq1MXhYdUtQk6Zr5mBnc4FhN9qi7DXqLHD5G7ZFUmGwfIcD2-0m1f1mwQS8yRD5-_aDCf3vutwddoi3crtivzyromwbKklR4qHunJ75LGZLZA8pJ_mXnUQ6TTsgRqPvPXgQPbSyGMf2z_DIPbQqCD_Bmc4dj9o6LozheBdDtcZCAjSPTAd_uiaGF1dGhEYXRhWOFJlg3liA6MaHQ0Fw9kdmBbj-SuuaKGMseZXPO6gx2XY0EAAAACxe9V_62aS5-1gK3rr-Am0ACAWlHiMqH6UhUs-d43z-aGlE3nsXuEOQpa9P9pwpqb4tmvtBMBfGvAV2wUrqBCDENjkkxd6kIRzZQKcluyOFlyW_vXVZSAEgod1xj-1QmFpuwyBVnlkQGefRbmUjbEt5iE4q3tdjy65EWIekO0SNjCQx3LxIJMzi25fgUkI9Y-gg2kAQEDJyAGIVggnB_oUZDQU0esRlNPmjEO96aMDTgs34D8Dv31tAwhUZo",
                "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiN0pVQmpXWkZkRm96dWx4YjcxRHZIa2gzUDZXS1VHNEVsVW83d0VrS2ljMkpFVEpNQUlLQ2Y3ckJFOVlrc0k1b05qRHpRNkhxaDZFNzNPeTZTUGNNbnciLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9"
            },
            "type": "public-key",
            "clientExtensionResults": {},
            "transports": [
                "usb"
            ]
        }"""
        challenge = base64url_to_bytes(
            "7JUBjWZFdFozulxb71DvHkh3P6WKUG4ElUo7wEkKic2JETJMAIKCf7rBE9YksI5oNjDzQ6Hqh6E73Oy6SPcMnw"
        )
        rp_id = "localhost"
        expected_origin = "http://localhost:5000"

        verification = verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_origin=expected_origin,
            expected_rp_id=rp_id,
        )

        assert verification.fmt == AttestationFormat.PACKED
        assert verification.credential_id == base64url_to_bytes(
            "WlHiMqH6UhUs-d43z-aGlE3nsXuEOQpa9P9pwpqb4tmvtBMBfGvAV2wUrqBCDENjkkxd6kIRzZQKcluyOFlyW_vXVZSAEgod1xj-1QmFpuwyBVnlkQGefRbmUjbEt5iE4q3tdjy65EWIekO0SNjCQx3LxIJMzi25fgUkI9Y-gg0"
        )

    def test_verify_attestation_from_samsung_pass(self) -> None:
        """
        Samsung Pass' attestation certificate ("Samsung Electronics FIDO2 Attestation") encodes
        explicit NULL parameters in its ecdsa-with-SHA256 signature AlgorithmIdentifier, which
        cryptography >= 49.0.0 refuses to load.
        """
        credential = """{
            "id": "2HSjHnh6MJpYWpxZRwaRklp0QYA6W7NepLha6aIOBP0",
            "rawId": "2HSjHnh6MJpYWpxZRwaRklp0QYA6W7NepLha6aIOBP0",
            "response": {
                "attestationObject": "o2NmbXRmcGFja2VkZ2F0dFN0bXSjY2FsZyZjc2lnWEcwRQIhAL7ldm4jSI32yNkyM_aFp7bdZT51LWfhG38v1U7gVYivAiBdOay8A_wcvo3K-nMI3V0qA2mXA_1-QOtl273yihvyyWN4NWOBWQJmMIICYjCCAgegAwIBAgIIQIptBvvKZAAwDAYIKoZIzj0EAwIFADCBpjEfMB0GA1UEAxMWU2Ftc3VuZyBFbGVjdHJvbmljcyBDQTEcMBoGA1UEChMTU2Ftc3VuZyBFbGVjdHJvbmljczEXMBUGA1UECxMOU2Ftc3VuZyBNb2JpbGUxEzARBgNVBAcTClN1d29uIGNpdHkxCzAJBgNVBAYTAktSMSowKAYKCZImiZPyLGQBAQwaU2Ftc3VuZ0RldmljZVJvb3RDQUtleV9FQ0MwHhcNMjUwNDEwMDY1ODM1WhcNNDUwNDA1MDY1ODM1WjB_MQswCQYDVQQGEwJLUjEcMBoGA1UECgwTU2Ftc3VuZyBFbGVjdHJvbmljczEiMCAGA1UECwwZQXV0aGVudGljYXRvciBBdHRlc3RhdGlvbjEuMCwGA1UEAwwlU2Ftc3VuZyBFbGVjdHJvbmljcyBGSURPMiBBdHRlc3RhdGlvbjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHovNTTnrWQgvDY9HlpStEiockEL-_5oosaZYIfCqYhg6cfGhlleglfhLj_Kmtfs8fXnMN0BH00kjQUVt2hX0NajQzBBMAwGA1UdEwEB_wQCMAAwDgYDVR0PAQH_BAQDAgbAMCEGCysGAQQBguUcAQEEBBIEEFNBTVNVTkcAAAAAAAAAAAAwDAYIKoZIzj0EAwIFAANHADBEAiBk3HNHtSccCRMd0Jv2WkpVgjqgr8IoWW139Icx-Tr-bQIgE_n8ep5JDLPuslua4qbJNFUfhGAOMtt-rrBzfqz-SjFoYXV0aERhdGFYpOmoiJnw46ubmPaT4HOKN3JaPvgTDzaWsk3d2xRQJIgNXQAAAABTQU1TVU5HAAAAAAAAAAAAACDYdKMeeHowmlhanFlHBpGSWnRBgDpbs16kuFrpog4E_aUBAgMmIAEhWCAd1rcFACPhirsSbTMTwkKUnIcH0yWHHWc_Uvsf7BRvXyJYIHTe07nX-7gWB92aw4JxajTAGtK7n7sX48JlAtR-OgpH",
                "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiQzl1LTFKdjdWTDNKY2V5cFNQUDVON09xanlZdUpBOGxpX1BPOXM3TVEwQSIsIm9yaWdpbiI6Imh0dHBzOi8vd3d3LndlYmF1dGhuLm1lIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"
            },
            "type": "public-key",
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
            "transports": [
                "hybrid",
                "internal"
            ]
        }"""
        challenge = base64url_to_bytes("C9u-1Jv7VL3JceypSPP5N7OqjyYuJA8li_PO9s7MQ0A")
        rp_id = "www.webauthn.me"
        expected_origin = "https://www.webauthn.me"

        verification = verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_origin=expected_origin,
            expected_rp_id=rp_id,
        )

        assert verification.fmt == AttestationFormat.PACKED
        assert verification.credential_id == base64url_to_bytes(
            "2HSjHnh6MJpYWpxZRwaRklp0QYA6W7NepLha6aIOBP0"
        )
        assert verification.aaguid == "53414d53-554e-4700-0000-000000000000"


class TestVerifyRegistrationResponsePackedCertRequirements(TestCase):
    """
    The attestation certificate in a packed "x5c" attestation must meet
    https://www.w3.org/TR/webauthn-2/#sctn-packed-attestation-cert-requirements
    """

    def _verify(
        self,
        *,
        subject_attributes: list,
        ca: bool,
        aaguid_extension_value: Optional[bytes] = None,
        aaguid_extension_critical: bool = False,
        with_root_cert: bool = True,
        x509_version_1: bool = False,
    ) -> None:
        now = datetime.datetime.now(datetime.timezone.utc)
        root_key = ec.generate_private_key(ec.SECP256R1())
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root")])
        root_cert = (
            x509.CertificateBuilder()
            .subject_name(root_name)
            .issuer_name(root_name)
            .public_key(root_key.public_key())
            .serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(root_key, hashes.SHA256())
        )
        attestation_key = ec.generate_private_key(ec.SECP256R1())
        # Skip cryptography's attribute validation so non-compliant subjects (e.g. a three-letter
        # C) can be built. It warns instead of raising when skipped, so silence that.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            subject = x509.Name(
                [
                    x509.NameAttribute(oid, value, _validate=False)
                    for oid, value in subject_attributes
                ]
            )
        attestation_cert_builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(root_name)
            .public_key(attestation_key.public_key())
            .serial_number(2)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        )
        if aaguid_extension_value is not None:
            attestation_cert_builder = attestation_cert_builder.add_extension(
                x509.UnrecognizedExtension(AAGUID_OID, aaguid_extension_value),
                critical=aaguid_extension_critical,
            )
        attestation_cert = attestation_cert_builder.sign(root_key, hashes.SHA256())
        attestation_cert_bytes = attestation_cert.public_bytes(serialization.Encoding.DER)
        if x509_version_1:
            attestation_cert_bytes = to_x509_v1(attestation_cert_bytes, root_key)

        credential_key = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
        credential_id = b"credential-id"
        auth_data = b"".join(
            [
                hashlib.sha256(b"example.com").digest(),
                bytes([0x45]),  # UP, UV, AT
                struct.pack(">I", 0),
                CERT_REQUIREMENTS_AAGUID,
                struct.pack(">H", len(credential_id)),
                credential_id,
                encode_cbor(
                    {
                        1: 2,
                        3: -7,
                        -1: 1,
                        -2: credential_key.x.to_bytes(32, "big"),
                        -3: credential_key.y.to_bytes(32, "big"),
                    }
                ),
            ]
        )
        challenge = b"challenge"
        client_data_json = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": bytes_to_base64url(challenge),
                "origin": "https://example.com",
            }
        ).encode()
        sig = attestation_key.sign(
            auth_data + hashlib.sha256(client_data_json).digest(), ec.ECDSA(hashes.SHA256())
        )
        attestation_object = encode_cbor(
            {
                "fmt": "packed",
                "attStmt": {
                    "alg": -7,
                    "sig": sig,
                    "x5c": [attestation_cert_bytes],
                },
                "authData": auth_data,
            }
        )

        verify_registration_response(
            credential={
                "id": bytes_to_base64url(credential_id),
                "rawId": bytes_to_base64url(credential_id),
                "response": {
                    "attestationObject": bytes_to_base64url(attestation_object),
                    "clientDataJSON": bytes_to_base64url(client_data_json),
                },
                "type": "public-key",
            },
            expected_challenge=challenge,
            expected_origin="https://example.com",
            expected_rp_id="example.com",
            pem_root_certs_bytes_by_fmt=(
                {AttestationFormat.PACKED: [root_cert.public_bytes(serialization.Encoding.PEM)]}
                if with_root_cert
                else None
            ),
        )

    def test_cert_requirements(self) -> None:
        valid_subject = [
            (NameOID.COUNTRY_NAME, "US"),
            (NameOID.ORGANIZATION_NAME, "Test Vendor"),
            (NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
            (NameOID.COMMON_NAME, "Test Authenticator"),
        ]

        # Sanity check that a compliant certificate verifies
        self._verify(subject_attributes=valid_subject, ca=False)

        c_error = "Certificate subject C was not a two-character ISO 3166 code"
        ou_error = 'Certificate subject OU was not "Authenticator Attestation"'
        # (expected error, subject attributes, ca). A list, since some cases share an error
        invalid_cases = [
            ("Certificate subject was missing C", valid_subject[1:], False),
            (c_error, [(NameOID.COUNTRY_NAME, "USA")] + valid_subject[1:], False),
            (c_error, [(NameOID.COUNTRY_NAME, "U")] + valid_subject[1:], False),
            # Split values must not be joined into a match
            (
                c_error,
                [(NameOID.COUNTRY_NAME, "U"), (NameOID.COUNTRY_NAME, "S")] + valid_subject[1:],
                False,
            ),
            ("Certificate subject was missing O", [valid_subject[0]] + valid_subject[2:], False),
            (
                ou_error,
                valid_subject[:2]
                + [
                    (NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator "),
                    (NameOID.ORGANIZATIONAL_UNIT_NAME, "Attestation"),
                ]
                + valid_subject[3:],
                False,
            ),
            ("Certificate subject was missing CN", valid_subject[:3], False),
            ("Certificate Basic Constraints CA was not False", valid_subject, True),
        ]

        for expected_error, subject_attributes, ca in invalid_cases:
            with self.subTest(expected_error=expected_error, subject=subject_attributes, ca=ca):
                with self.assertRaisesRegex(InvalidRegistrationResponse, expected_error):
                    self._verify(subject_attributes=subject_attributes, ca=ca)

    def test_raises_on_x509_version_1(self) -> None:
        valid_subject = [
            (NameOID.COUNTRY_NAME, "US"),
            (NameOID.ORGANIZATION_NAME, "Test Vendor"),
            (NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
            (NameOID.COMMON_NAME, "Test Authenticator"),
        ]

        # The v1 certificate chains to the root, so only the version check rejects it
        for with_root_cert in (True, False):
            with self.subTest(with_root_cert=with_root_cert):
                with self.assertRaisesRegex(
                    InvalidRegistrationResponse, r"Certificate version was not 3 \(Packed\)"
                ):
                    self._verify(
                        subject_attributes=valid_subject,
                        ca=False,
                        with_root_cert=with_root_cert,
                        x509_version_1=True,
                    )

    def test_aaguid_extension(self) -> None:
        valid_subject = [
            (NameOID.COUNTRY_NAME, "US"),
            (NameOID.ORGANIZATION_NAME, "Test Vendor"),
            (NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
            (NameOID.COMMON_NAME, "Test Authenticator"),
        ]

        # A matching extension verifies
        self._verify(
            subject_attributes=valid_subject,
            ca=False,
            aaguid_extension_value=der_octet_string(CERT_REQUIREMENTS_AAGUID),
        )

        # OpenSSL rejects the unrecognized critical extension during chain validation, so the
        # critical case runs without a root to reach the packed check
        invalid_cases = {
            r'AAGUID "cb69481e8ff7403993ec0a2729a154a8" did not match authenticator data AAGUID "00000000000000000000000000000000" \(Packed\)': (
                der_octet_string(OTHER_AAGUID),
                False,
                True,
            ),
            r"id-fido-gen-ce-aaguid\) was marked as critical \(Packed\)": (
                der_octet_string(CERT_REQUIREMENTS_AAGUID),
                True,
                False,
            ),
            r"value was not a DER-encoded 16-byte AAGUID \(Packed\)": (
                CERT_REQUIREMENTS_AAGUID,
                False,
                True,
            ),
        }

        for expected_error, (extension_value, critical, with_root_cert) in invalid_cases.items():
            with self.subTest(expected_error):
                with self.assertRaisesRegex(InvalidRegistrationResponse, expected_error):
                    self._verify(
                        subject_attributes=valid_subject,
                        ca=False,
                        aaguid_extension_value=extension_value,
                        aaguid_extension_critical=critical,
                        with_root_cert=with_root_cert,
                    )
