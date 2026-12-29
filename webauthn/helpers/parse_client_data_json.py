import binascii
import json
from json.decoder import JSONDecodeError

from .base64url_to_bytes import base64url_to_bytes
from .byteslike_to_bytes import byteslike_to_bytes
from .exceptions import InvalidJSONStructure
from .structs import CollectedClientData, TokenBinding


def parse_client_data_json(val: bytes) -> CollectedClientData:
    """
    Break apart `response.clientDataJSON` buffer into structured data
    """
    val = byteslike_to_bytes(val)

    try:
        json_dict = json.loads(val)
    except (JSONDecodeError, UnicodeDecodeError):
        raise InvalidJSONStructure("Unable to decode clientDataJSON bytes as JSON")

    if type(json_dict) is not dict:
        raise InvalidJSONStructure("clientDataJSON was not a dict")

    # Ensure required values are present in client data
    if "type" not in json_dict:
        raise InvalidJSONStructure('clientDataJSON missing required property "type"')
    if not isinstance(json_dict["type"], str):
        raise InvalidJSONStructure('clientDataJSON property "type" must be a string')
    if "challenge" not in json_dict:
        raise InvalidJSONStructure('clientDataJSON missing required property "challenge"')
    if not isinstance(json_dict["challenge"], str):
        raise InvalidJSONStructure('clientDataJSON property "challenge" must be a string')
    if "origin" not in json_dict:
        raise InvalidJSONStructure('clientDataJSON missing required property "origin"')
    if not isinstance(json_dict["origin"], str):
        raise InvalidJSONStructure('clientDataJSON property "origin" must be a string')

    try:
        challenge_bytes = base64url_to_bytes(json_dict["challenge"])
    except (binascii.Error, ValueError) as exc:
        raise InvalidJSONStructure(
            'clientDataJSON property "challenge" was not valid Base64URL'
        ) from exc

    client_data = CollectedClientData(
        type=json_dict["type"],
        challenge=challenge_bytes,
        origin=json_dict["origin"],
    )

    # Populate optional values if set
    if "crossOrigin" in json_dict:
        cross_origin = json_dict["crossOrigin"]
        if not isinstance(cross_origin, bool):
            raise InvalidJSONStructure('clientDataJSON property "crossOrigin" must be a boolean')
        client_data.cross_origin = cross_origin

    if "tokenBinding" in json_dict:
        token_binding_dict = json_dict["tokenBinding"]

        # Some U2F devices set a string to `token_binding`, in which case ignore it
        if type(token_binding_dict) is dict:
            if "status" not in token_binding_dict:
                raise InvalidJSONStructure('token_binding missing required property "status"')

            status = token_binding_dict["status"]
            try:
                # This will raise ValidationError on an unexpected status
                token_binding = TokenBinding(status=status)

                # Handle optional values
                if "id" in token_binding_dict:
                    id = token_binding_dict["id"]
                    token_binding.id = f"{id}"

                client_data.token_binding = token_binding
            except Exception:
                # If we encounter a status we don't expect then ignore token_binding
                # completely
                pass

    return client_data
