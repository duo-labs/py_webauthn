import re
from base64 import b64decode

# Both the Base64URL and the standard Base64 alphabets are accepted, as
# some authenticators/clients emit standard Base64 in credential JSON.
_BASE64_RE = re.compile(r"[A-Za-z0-9_+/-]*")


def base64url_to_bytes(val: str) -> bytes:
    """
    Convert a Base64URL-encoded string to bytes.

    Padding is optional, but the value must otherwise be well-formed:
    characters outside the Base64/Base64URL alphabets and misplaced or
    excess padding are rejected with ``ValueError`` instead of being
    silently ignored, so malformed input cannot decode to the same bytes
    as a well-formed value.
    """
    if not isinstance(val, str):
        raise TypeError("Base64URL value must be a string")

    core = val.rstrip("=")
    padding = len(val) - len(core)
    if (
        padding > 2
        or (padding and len(val) % 4 != 0)
        or len(core) % 4 == 1
        or not _BASE64_RE.fullmatch(core)
    ):
        raise ValueError("Invalid base64url-encoded string")

    # Python's decoder requires correct padding, so add back the amount
    # implied by the unpadded length.
    return b64decode(core + "=" * (-len(core) % 4), altchars=b"-_", validate=True)
