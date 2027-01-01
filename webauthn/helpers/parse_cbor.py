from typing import Any

import cbor2

from .byteslike_to_bytes import byteslike_to_bytes
from .exceptions import InvalidCBORData


def parse_cbor(data: bytes) -> Any:
    """
    Attempt to decode CBOR-encoded data.

    Raises:
        `helpers.exceptions.InvalidCBORData` if data cannot be decoded
    """
    try:
        data = byteslike_to_bytes(data)
        """
        Disallowing duplicate keys accounts for a Python-specific quirk that allows key overwrite
        in malicious CBOR, so e.g. {1: "foo", True: "bar"} does not become {1: "bar"}.

        See https://github.com/duo-labs/py_webauthn/issues/265

        Shared references (tag 29) can make small malicious CBOR expand exponentially, and
        WebAuthn data never uses them.

        See https://github.com/agronholm/cbor2/security/advisories/GHSA-99m7-8jhv-5j97
        """
        to_return = cbor2.loads(data, allow_duplicate_keys=False, value_sharing=False)
    except Exception as exc:
        raise InvalidCBORData("Could not decode CBOR data. See __cause__ for more info") from exc

    return to_return
