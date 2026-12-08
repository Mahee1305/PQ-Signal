"""Canonical encoding of byte fields.

Before we hash, sign, or send a structure made of several byte strings, we
need exactly one way to turn it into bytes. Plain concatenation is
ambiguous: the fields ["ab", "c"] and ["a", "bc"] would both become "abc",
so a hash or signature over one would also "cover" the other.

Our rule: each field is written as a 4-byte big-endian length followed by
the field's bytes. An absent optional field is written as length 0. The
decoder is strict and rejects anything that is not exactly what the encoder
would have produced.
"""

from collections.abc import Sequence

from pqsignal.constants import LENGTH_PREFIX_SIZE, MAX_FIELD_LENGTH, MAX_UINT32, UINT32_SIZE
from pqsignal.errors import EncodingError


def encode_fields(fields: Sequence[bytes]) -> bytes:
    """Encode a list of byte strings into one unambiguous byte string.

    Every field gets a length prefix, so no two different field lists can
    ever encode to the same bytes.
    """
    encoded_parts: list[bytes] = []
    for field in fields:
        if len(field) > MAX_FIELD_LENGTH:
            raise EncodingError(f"field of {len(field)} bytes exceeds the maximum")
        # Length first, then the field itself.
        encoded_parts.append(len(field).to_bytes(LENGTH_PREFIX_SIZE, "big"))
        encoded_parts.append(field)
    return b"".join(encoded_parts)


def decode_fields(data: bytes, expected_count: int) -> list[bytes]:
    """Split bytes made by encode_fields back into exactly expected_count fields.

    Raises EncodingError if the data is truncated, has bytes left over, or
    holds a different number of fields. Being strict here means an attacker
    cannot smuggle in extra data that some other part of the code might read.
    """
    fields: list[bytes] = []
    position = 0
    while position < len(data):
        # Read the 4-byte length prefix.
        if position + LENGTH_PREFIX_SIZE > len(data):
            raise EncodingError("truncated length prefix")
        length = int.from_bytes(data[position : position + LENGTH_PREFIX_SIZE], "big")
        position += LENGTH_PREFIX_SIZE

        # Read exactly that many bytes of field data.
        if length > MAX_FIELD_LENGTH:
            raise EncodingError(f"field length {length} exceeds the maximum")
        if position + length > len(data):
            raise EncodingError("truncated field")
        fields.append(data[position : position + length])
        position += length

        # Stop early rather than parse an unbounded number of fields.
        if len(fields) > expected_count:
            raise EncodingError(f"more than the expected {expected_count} fields")

    if len(fields) != expected_count:
        raise EncodingError(f"expected {expected_count} fields, found {len(fields)}")
    return fields


def encode_uint32(value: int) -> bytes:
    """Encode a non-negative integer (a key ID or a message counter) as 4 bytes."""
    if not 0 <= value <= MAX_UINT32:
        raise EncodingError(f"{value} does not fit in 4 bytes")
    return value.to_bytes(UINT32_SIZE, "big")


def decode_uint32(data: bytes) -> int:
    """Decode exactly 4 big-endian bytes into an integer."""
    if len(data) != UINT32_SIZE:
        raise EncodingError(f"expected {UINT32_SIZE} bytes for an integer, got {len(data)}")
    return int.from_bytes(data, "big")


def require_length(data: bytes, expected_length: int, what: str) -> bytes:
    """Return data unchanged if it has exactly the expected length.

    Parsers call this for every fixed-size field (keys, ciphertexts), so a
    wrongly sized value is rejected at the boundary instead of failing deep
    inside a cryptographic library.
    """
    if len(data) != expected_length:
        raise EncodingError(f"{what} must be {expected_length} bytes, got {len(data)}")
    return data


def require_optional_length(data: bytes, expected_length: int, what: str) -> bytes | None:
    """Parse an optional fixed-size field: empty means absent (None).

    Any non-empty value must have exactly the expected length.
    """
    if data == b"":
        return None
    return require_length(data, expected_length, what)
