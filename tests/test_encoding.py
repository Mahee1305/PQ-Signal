"""Tests for the canonical length-prefixed encoding."""

import pytest

from pqsignal.constants import LENGTH_PREFIX_SIZE, MAX_FIELD_LENGTH, MAX_UINT32
from pqsignal.encoding import (
    decode_fields,
    decode_uint32,
    encode_fields,
    encode_uint32,
    require_length,
    require_optional_length,
)
from pqsignal.errors import EncodingError


@pytest.mark.parametrize(
    "fields",
    [[], [b""], [b"a"], [b"", b""], [b"hello", b"", b"world"], [bytes(range(256)) * 4]],
)
def test_encode_decode_round_trip(fields: list[bytes]) -> None:
    assert decode_fields(encode_fields(fields), len(fields)) == fields


def test_encoding_is_unambiguous() -> None:
    # The classic ambiguity of plain concatenation must not exist.
    assert encode_fields([b"ab", b"c"]) != encode_fields([b"a", b"bc"])
    assert encode_fields([b"", b"a"]) != encode_fields([b"a", b""])


def test_encoding_layout_is_length_then_bytes() -> None:
    assert encode_fields([b"ab", b"c"]) == b"\x00\x00\x00\x02ab\x00\x00\x00\x01c"


def test_decode_rejects_truncated_length_prefix() -> None:
    with pytest.raises(EncodingError):
        decode_fields(b"\x00\x00", 1)


def test_decode_rejects_truncated_field() -> None:
    with pytest.raises(EncodingError):
        decode_fields(b"\x00\x00\x00\x05abc", 1)


def test_decode_rejects_trailing_bytes() -> None:
    data = encode_fields([b"abc"]) + b"\x00"
    with pytest.raises(EncodingError):
        decode_fields(data, 1)


@pytest.mark.parametrize("expected_count", [1, 3])
def test_decode_rejects_wrong_field_count(expected_count: int) -> None:
    with pytest.raises(EncodingError):
        decode_fields(encode_fields([b"a", b"b"]), expected_count)


def test_decode_rejects_oversized_field() -> None:
    too_long = (MAX_FIELD_LENGTH + 1).to_bytes(LENGTH_PREFIX_SIZE, "big")
    with pytest.raises(EncodingError):
        decode_fields(too_long + b"x", 1)


def test_encode_rejects_oversized_field() -> None:
    with pytest.raises(EncodingError):
        encode_fields([bytes(MAX_FIELD_LENGTH + 1)])


@pytest.mark.parametrize("value", [0, 1, 256, MAX_UINT32])
def test_uint32_round_trip(value: int) -> None:
    assert decode_uint32(encode_uint32(value)) == value


@pytest.mark.parametrize("value", [-1, MAX_UINT32 + 1])
def test_uint32_rejects_out_of_range(value: int) -> None:
    with pytest.raises(EncodingError):
        encode_uint32(value)


def test_decode_uint32_requires_exactly_four_bytes() -> None:
    with pytest.raises(EncodingError):
        decode_uint32(b"\x00\x01")


def test_require_length() -> None:
    assert require_length(b"abc", 3, "field") == b"abc"
    with pytest.raises(EncodingError):
        require_length(b"abc", 4, "field")


def test_require_optional_length() -> None:
    assert require_optional_length(b"", 3, "field") is None
    assert require_optional_length(b"abc", 3, "field") == b"abc"
    with pytest.raises(EncodingError):
        require_optional_length(b"ab", 3, "field")
