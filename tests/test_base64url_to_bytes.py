from unittest import TestCase

from webauthn.helpers.base64url_to_bytes import base64url_to_bytes


class TestWebAuthnBase64URLToBytes(TestCase):
    def test_converts_base64url_string_to_buffer(self) -> None:
        output = base64url_to_bytes("AQIDBAU")

        assert output == bytes([1, 2, 3, 4, 5])

    def test_accepts_optional_padding(self) -> None:
        assert base64url_to_bytes("AQIDBAU=") == bytes([1, 2, 3, 4, 5])
        assert base64url_to_bytes("AQIDBA==") == bytes([1, 2, 3, 4])
        assert base64url_to_bytes("AQIDBA") == bytes([1, 2, 3, 4])

    def test_accepts_base64url_alphabet(self) -> None:
        assert base64url_to_bytes("-_8") == bytes([0xFB, 0xFF])

    def test_rejects_characters_outside_base64url_alphabet(self) -> None:
        # Previously these were silently ignored, so distinct malformed
        # strings decoded to the same bytes as the well-formed value.
        for val in ("AQ!IDBAU", "AQ ID BAU", "AQIDBAU\n", "AQIDBAU\x00"):
            with self.assertRaises(ValueError):
                base64url_to_bytes(val)

    def test_accepts_standard_base64_alphabet(self) -> None:
        # Some authenticators/clients emit standard Base64 in credential
        # JSON (see the TPM attestation fixtures), so keep accepting it.
        assert base64url_to_bytes("+/8=") == bytes([0xFB, 0xFF])
        assert base64url_to_bytes("+/8") == bytes([0xFB, 0xFF])

    def test_rejects_malformed_padding(self) -> None:
        for val in ("AQIDBAU===", "====", "AQIDBAU==", "AQ=IDBAU"):
            with self.assertRaises(ValueError):
                base64url_to_bytes(val)

    def test_rejects_impossible_length(self) -> None:
        with self.assertRaises(ValueError):
            base64url_to_bytes("A")
