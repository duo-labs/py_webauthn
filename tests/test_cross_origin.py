import hashlib
import json
import struct
from unittest import TestCase

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from webauthn import verify_authentication_response, verify_registration_response
from webauthn.helpers import bytes_to_base64url, encode_cbor
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse

CHALLENGE = b"challenge-bytes-0123456789"
ORIGIN = "https://example.com"
RP_ID = "example.com"
CRED_ID = b"cred-id-0123456789"


def _signed_assertion(cross_origin):
    key = ec.generate_private_key(ec.SECP256R1())
    nums = key.public_key().public_numbers()
    cose_key = encode_cbor(
        {
            1: 2,
            3: -7,
            -1: 1,
            -2: nums.x.to_bytes(32, "big"),
            -3: nums.y.to_bytes(32, "big"),
        }
    )
    client_data = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": bytes_to_base64url(CHALLENGE),
            "origin": ORIGIN,
            "crossOrigin": cross_origin,
        }
    ).encode()
    auth_data = hashlib.sha256(RP_ID.encode()).digest() + bytes([0x01]) + struct.pack(">I", 1)
    signature = key.sign(
        auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
    )
    credential = {
        "id": bytes_to_base64url(CRED_ID),
        "rawId": bytes_to_base64url(CRED_ID),
        "response": {
            "authenticatorData": bytes_to_base64url(auth_data),
            "clientDataJSON": bytes_to_base64url(client_data),
            "signature": bytes_to_base64url(signature),
        },
        "type": "public-key",
    }
    return credential, cose_key


class TestCrossOrigin(TestCase):
    def _verify_auth(self, cross_origin, **kwargs):
        credential, cose_key = _signed_assertion(cross_origin)
        return verify_authentication_response(
            credential=credential,
            expected_challenge=CHALLENGE,
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            credential_public_key=cose_key,
            credential_current_sign_count=0,
            **kwargs,
        )

    def test_authentication_same_origin_ok(self):
        self.assertEqual(self._verify_auth(False).new_sign_count, 1)

    def test_authentication_rejects_unexpected_cross_origin(self):
        with self.assertRaisesRegex(InvalidAuthenticationResponse, "cross-origin"):
            self._verify_auth(True)

    def test_authentication_accepts_expected_cross_origin(self):
        result = self._verify_auth(True, expected_cross_origin=True)
        self.assertEqual(result.new_sign_count, 1)

    def test_registration_rejects_unexpected_cross_origin(self):
        client_data = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": bytes_to_base64url(CHALLENGE),
                "origin": ORIGIN,
                "crossOrigin": True,
            }
        ).encode()
        credential = {
            "id": bytes_to_base64url(CRED_ID),
            "rawId": bytes_to_base64url(CRED_ID),
            "response": {
                "clientDataJSON": bytes_to_base64url(client_data),
                "attestationObject": bytes_to_base64url(b"\x00"),
            },
            "type": "public-key",
        }
        with self.assertRaisesRegex(InvalidRegistrationResponse, "cross-origin"):
            verify_registration_response(
                credential=credential,
                expected_challenge=CHALLENGE,
                expected_rp_id=RP_ID,
                expected_origin=ORIGIN,
            )
