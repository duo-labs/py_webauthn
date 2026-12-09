from unittest import TestCase

from webauthn import base64url_to_bytes, verify_authentication_response
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.exceptions import InvalidAuthenticationResponse


class TestVerifyAuthenticationResponseES384(TestCase):
    """
    ES384 (-35) on P-384. The response below is synthetic: it was signed with a throwaway
    P-384 key generated with the cryptography library, not captured from a real authenticator.
    """

    signature = "MGUCMFbWpBBb9cgFC9w6o_7ZjG73X4dc8KNUdEYGpw7llqrpBuKyZ8NYUKIjTLmHZyQdMAIxANsfD3hyw51b6HXmbd1pciKZwtSthzsTy309xqa6HdxaChQNiBjCTsKK2CWRYF9Ssg"

    def _credential(self, signature: str) -> dict:
        return {
            "id": "CE93QxyXXDSM00l100w_azVyRZOXFAprSbUXu6ZhZZE",
            "rawId": "CE93QxyXXDSM00l100w_azVyRZOXFAprSbUXu6ZhZZE",
            "response": {
                "authenticatorData": "dKbqkhPJnC90siSSsyDPQCYqlMGpUKA5fyklC2CEHvAFAAAACA",
                "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiSVFaWTdFR0dQRmFIc1Vwd01uSzNtRVdRLWU1bXpEUWNYNTZkOXNvOXRzQSIsIm9yaWdpbiI6Imh0dHBzOi8vd2ViYXV0aG4uaW8iLCJjcm9zc09yaWdpbiI6ZmFsc2V9",
                "signature": signature,
                "userHandle": "d2ViYXV0aG5pby1lczM4NA",
            },
            "type": "public-key",
            "clientExtensionResults": {},
        }

    def setUp(self) -> None:
        self.challenge = base64url_to_bytes("IQZY7EGGPFaHsUpwMnK3mEWQ-e5mzDQcX56d9so9tsA")
        self.credential_public_key = base64url_to_bytes(
            "pQECAzgiIAIhWDDSVDp7PUQU39Qd-1uySSCLMnlSk-Oqc382OtodrEsgUu7B_NMxZZPu72xiVZoPgQMiWDDffLqOyrVPNyVqWLXx6Hai1_fqCy4VDfiRzfHsO9Ix7J1JBoXiDM2oV-mzvTf1Q24"
        )

    def test_verify_es384_response(self) -> None:
        verification = verify_authentication_response(
            credential=self._credential(self.signature),
            expected_challenge=self.challenge,
            expected_rp_id="webauthn.io",
            expected_origin="https://webauthn.io",
            credential_public_key=self.credential_public_key,
            credential_current_sign_count=7,
        )

        self.assertEqual(verification.new_sign_count, 8)

    def test_raises_on_bad_es384_signature(self) -> None:
        signature = bytearray(base64url_to_bytes(self.signature))
        signature[-1] ^= 0x01

        with self.assertRaisesRegex(InvalidAuthenticationResponse, "Could not verify"):
            verify_authentication_response(
                credential=self._credential(bytes_to_base64url(bytes(signature))),
                expected_challenge=self.challenge,
                expected_rp_id="webauthn.io",
                expected_origin="https://webauthn.io",
                credential_public_key=self.credential_public_key,
                credential_current_sign_count=7,
            )
