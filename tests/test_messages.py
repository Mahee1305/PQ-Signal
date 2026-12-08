"""Tests for the wire formats: round trips and strict parsing."""

import pytest

from pqsignal.encoding import decode_fields, encode_fields
from pqsignal.errors import EncodingError, UnsupportedVersionError
from pqsignal.handshake import start_handshake_as_alice
from pqsignal.messages import (
    InitialMessage,
    MessageHeader,
    RatchetMessage,
    encode_plaintext,
    parse_bundle,
    parse_identity,
    parse_plaintext,
    parse_prefix,
    parse_wire_message,
    serialize_identity,
    serialize_one_time_prekey,
    serialize_pq_prekey,
    serialize_prefix,
    serialize_signed_prekey,
    serialize_wire_message,
)
from pqsignal.primitives import kem
from tests.helpers import make_user, take_bundle


def test_identity_round_trip() -> None:
    identity = make_user("alice").identity.public
    assert parse_identity(serialize_identity(identity)) == identity


def test_bundle_round_trip() -> None:
    bundle = take_bundle(make_user("bob"))
    assert bundle.one_time_prekey is not None and bundle.pq_prekey is not None
    parsed = parse_bundle(
        serialize_identity(bundle.identity),
        serialize_signed_prekey(bundle.signed_prekey),
        serialize_one_time_prekey(bundle.one_time_prekey),
        serialize_pq_prekey(bundle.pq_prekey),
    )
    assert parsed == bundle


def test_prefix_round_trip_is_canonical() -> None:
    handshake = start_handshake_as_alice(make_user("alice").identity, take_bundle(make_user("bob")))
    data = serialize_prefix(handshake.prefix)
    assert serialize_prefix(parse_prefix(data)) == data


def test_prefix_without_one_time_prekey_round_trip() -> None:
    bob = make_user("bob", one_time_count=0)
    handshake = start_handshake_as_alice(make_user("alice").identity, take_bundle(bob))
    assert handshake.prefix.one_time_prekey_id is None
    assert parse_prefix(serialize_prefix(handshake.prefix)) == handshake.prefix


def test_wire_message_round_trips() -> None:
    header = MessageHeader(
        ratchet_public_key=bytes(range(32)),
        kem_encapsulation_key=kem.generate_ml_kem_keypair(kem.ML_KEM_768).encapsulation_key,
        kem_ciphertext=bytes(1088),
        previous_chain_length=2,
        message_number=7,
    )
    normal = RatchetMessage(header=header, ciphertext=b"ciphertext")
    assert parse_wire_message(serialize_wire_message(normal)) == normal
    handshake = start_handshake_as_alice(make_user("alice").identity, take_bundle(make_user("bob")))
    initial = InitialMessage(prefix=handshake.prefix, message=normal)
    assert parse_wire_message(serialize_wire_message(initial)) == initial


def test_wrong_version_rejected() -> None:
    handshake = start_handshake_as_alice(make_user("alice").identity, take_bundle(make_user("bob")))
    fields = decode_fields(serialize_prefix(handshake.prefix), 9)
    fields[0] = b"\x00"
    with pytest.raises(UnsupportedVersionError):
        parse_prefix(encode_fields(fields))


def test_wrong_key_size_rejected() -> None:
    identity = make_user("alice").identity.public
    fields = decode_fields(serialize_identity(identity), 5)
    fields[1] = fields[1][:31]
    with pytest.raises(EncodingError):
        parse_identity(encode_fields(fields))


def test_unknown_message_kind_rejected() -> None:
    with pytest.raises(EncodingError):
        parse_wire_message(encode_fields([b"\x07", b"", b""]))


def test_plaintext_round_trip() -> None:
    assert parse_plaintext(encode_plaintext(b"\x01", b"hello")) == (b"\x01", b"hello")
