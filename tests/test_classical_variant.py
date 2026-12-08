"""Tests for the classical (PQ-off) X3DH and Double Ratchet."""

import base64
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pqsignal.constants import MAX_SKIP
from pqsignal.encoding import decode_fields, encode_fields
from pqsignal.errors import (
    DecryptionError,
    SignatureError,
    SkippedMessageLimitError,
    UnknownPrekeyError,
    UnsupportedVersionError,
)
from server.app import create_app
from simulator import classical_variant as cv


def make_bob(
    one_time_count: int = 2,
) -> tuple[cv.ClassicalIdentity, cv.ClassicalPrekeyStore, cv.ClassicalBundle]:
    bob = cv.generate_classical_identity("bob")
    store, spk_id, spk_public, spk_signature, one_time = cv.generate_classical_prekeys(
        bob, 1, one_time_count
    )
    first = one_time[0] if one_time else None
    bundle = cv.ClassicalBundle(
        identity=bob.public,
        signed_prekey_id=spk_id,
        signed_prekey_public=spk_public,
        signed_prekey_signature=spk_signature,
        one_time_prekey_id=first[0] if first else None,
        one_time_prekey_public=first[1] if first else None,
    )
    return bob, store, bundle


def establish(
    one_time_count: int = 2,
) -> tuple[cv.ClassicalRatchetState, cv.ClassicalRatchetState]:
    """Run X3DH and return (Alice's ratchet, Bob's ratchet) after Bob decrypts message 1."""
    alice = cv.generate_classical_identity("alice")
    bob, store, bundle = make_bob(one_time_count)
    alice_result = cv.start_classical_handshake(alice, bundle)
    alice_state = cv.init_classical_ratchet_as_alice(alice_result)
    first = cv.classical_encrypt(alice_state, b"hello bob")
    bob_result, signed = cv.accept_classical_handshake(bob, store, alice_result.prefix)
    bob_state, plaintext = cv.classical_decrypt(
        cv.init_classical_ratchet_as_bob(bob_result, signed), first
    )
    assert plaintext == b"hello bob"
    return alice_state, bob_state


@pytest.mark.parametrize("one_time_count", [0, 2])
def test_x3dh_keys_agree(one_time_count: int) -> None:
    alice = cv.generate_classical_identity("alice")
    bob, store, bundle = make_bob(one_time_count)
    alice_result = cv.start_classical_handshake(alice, bundle)
    bob_result, _ = cv.accept_classical_handshake(bob, store, alice_result.prefix)
    assert alice_result.session_key == bob_result.session_key
    assert alice_result.transcript_hash == bob_result.transcript_hash


def test_transcript_differs_with_and_without_opk() -> None:
    alice = cv.generate_classical_identity("alice")
    _, _, bundle = make_bob(1)
    result = cv.start_classical_handshake(alice, bundle)
    without_opk = cv.classical_transcript_hash(
        replace(result.prefix, one_time_prekey_id=None),
        bundle.identity,
        bundle.signed_prekey_public,
        None,
    )
    assert result.transcript_hash != without_opk


def test_forged_signed_prekey_rejected() -> None:
    alice = cv.generate_classical_identity("alice")
    _, _, bundle = make_bob()
    forged = replace(bundle, signed_prekey_public=bytes(31) + b"\x09")
    with pytest.raises(SignatureError):
        cv.start_classical_handshake(alice, forged)


def test_bob_rejects_unknown_prekey_id() -> None:
    alice = cv.generate_classical_identity("alice")
    bob, store, bundle = make_bob()
    result = cv.start_classical_handshake(alice, bundle)
    with pytest.raises(UnknownPrekeyError):
        cv.accept_classical_handshake(bob, store, replace(result.prefix, signed_prekey_id=99))
    with pytest.raises(UnknownPrekeyError):
        cv.accept_classical_handshake(bob, store, replace(result.prefix, one_time_prekey_id=99))


def test_one_time_prekey_deleted_after_use() -> None:
    alice = cv.generate_classical_identity("alice")
    bob, store, bundle = make_bob()
    result = cv.start_classical_handshake(alice, bundle)
    cv.accept_classical_handshake(bob, store, result.prefix)
    cv.delete_used_classical_prekey(store, result.prefix)
    with pytest.raises(UnknownPrekeyError):
        cv.accept_classical_handshake(bob, store, result.prefix)


def test_ratchet_round_trip_many_turns() -> None:
    alice, bob = establish()
    for turn in range(10):
        sender, receiver = (alice, bob) if turn % 2 == 0 else (bob, alice)
        for index in range(3):
            message = f"turn {turn} message {index}".encode()
            receiver_new, plaintext = cv.classical_decrypt(
                receiver, cv.classical_encrypt(sender, message)
            )
            assert plaintext == message
            if turn % 2 == 0:
                bob = receiver_new
            else:
                alice = receiver_new
            receiver = receiver_new


def test_ratchet_out_of_order_delivery() -> None:
    alice, bob = establish()
    messages = [cv.classical_encrypt(alice, f"m{i}".encode()) for i in range(6)]
    order = [3, 0, 5, 1, 4, 2]
    for index in order:
        bob, plaintext = cv.classical_decrypt(bob, messages[index])
        assert plaintext == f"m{index}".encode()


def test_ratchet_rejects_beyond_max_skip() -> None:
    alice, bob = establish()
    for _ in range(MAX_SKIP + 2):
        far_message = cv.classical_encrypt(alice, b"x")
    with pytest.raises(SkippedMessageLimitError):
        cv.classical_decrypt(bob, far_message)


def test_failed_decrypt_leaves_state_unchanged() -> None:
    alice, bob = establish()
    good = cv.classical_encrypt(alice, b"good")
    header, ciphertext = decode_fields(good, 2)
    tampered = encode_fields([header, ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])])
    snapshot = repr(bob)
    with pytest.raises(DecryptionError):
        cv.classical_decrypt(bob, tampered)
    assert repr(bob) == snapshot
    _, plaintext = cv.classical_decrypt(bob, good)
    assert plaintext == b"good"


@pytest.mark.parametrize("field_index", [1, 2, 3])
def test_tampering_any_header_field_fails(field_index: int) -> None:
    alice, bob = establish()
    message = cv.classical_encrypt(alice, b"payload")
    header_bytes, ciphertext = decode_fields(message, 2)
    fields = decode_fields(header_bytes, 4)
    changed = bytearray(fields[field_index])
    changed[-1] ^= 1
    fields[field_index] = bytes(changed)
    with pytest.raises((DecryptionError, SkippedMessageLimitError, ValueError)):
        cv.classical_decrypt(bob, encode_fields([encode_fields(fields), ciphertext]))


def test_duplicate_message_rejected() -> None:
    alice, bob = establish()
    message = cv.classical_encrypt(alice, b"once")
    bob, _ = cv.classical_decrypt(bob, message)
    with pytest.raises(DecryptionError):
        cv.classical_decrypt(bob, message)


def test_pq_version_rejected_by_classical_parser() -> None:
    alice, _ = establish()
    message = cv.classical_encrypt(alice, b"x")
    header_bytes, _ = decode_fields(message, 2)
    fields = decode_fields(header_bytes, 4)
    fields[0] = b"\x01"
    with pytest.raises(UnsupportedVersionError):
        cv.parse_classical_header(encode_fields(fields))


def test_no_message_key_reused() -> None:
    alice, _ = establish()
    seen: set[bytes] = set()
    chain = alice.sending_chain_key
    assert chain is not None
    for _ in range(200):
        chain, message_key = cv.classical_chain_step(chain)
        assert message_key not in seen
        seen.add(message_key)


# ---------------------------------------------------------------------------
# End to end through the real relay server
# ---------------------------------------------------------------------------


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


@pytest.fixture
def server(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(str(tmp_path / "server.db"))) as client:
        yield client


def test_round_trip_through_server_with_offline_and_reordering(
    server: TestClient, tmp_path: Path
) -> None:
    # Bob registers and goes offline.
    bob = cv.generate_classical_identity("bob")
    store, spk_id, spk_public, spk_signature, one_time = cv.generate_classical_prekeys(bob, 1, 3)
    bob_token = server.post(
        "/register",
        json={
            "user_id": "bob",
            "identity": b64(cv.serialize_classical_identity(bob.public)),
            "signed_prekey": b64(
                cv.serialize_classical_signed_prekey(spk_id, spk_public, spk_signature)
            ),
            "one_time_prekeys": [
                {
                    "key_id": key_id,
                    "prekey": b64(cv.serialize_classical_one_time_prekey(key_id, pk)),
                }
                for key_id, pk in one_time
            ],
        },
    ).json()["token"]
    alice = cv.generate_classical_identity("alice")
    alice_token = server.post(
        "/register",
        json={
            "user_id": "alice",
            "identity": b64(cv.serialize_classical_identity(alice.public)),
            "signed_prekey": b64(b"unused"),
        },
    ).json()["token"]

    # Alice fetches Bob's bundle and sends three messages while Bob is offline.
    raw = server.get("/bundle/bob", headers={"Authorization": f"Bearer {alice_token}"}).json()
    bundle = cv.parse_classical_bundle(
        base64.b64decode(raw["identity"]),
        base64.b64decode(raw["signed_prekey"]),
        base64.b64decode(raw["one_time_prekey"]),
    )
    result = cv.start_classical_handshake(alice, bundle)
    alice_state = cv.init_classical_ratchet_as_alice(result)
    texts = [b"first", b"second", b"third"]
    for text in texts:
        wire = cv.build_classical_initial_message(
            result.prefix, cv.classical_encrypt(alice_state, text)
        )
        server.post(
            "/messages",
            headers={"Authorization": f"Bearer {alice_token}"},
            json={"recipient": "bob", "payload": b64(wire)},
        )

    # Bob comes online and processes them out of order.
    inbox = server.get("/messages", headers={"Authorization": f"Bearer {bob_token}"}).json()
    payloads = [base64.b64decode(m["payload"]) for m in inbox["messages"]]
    payloads = [payloads[2], payloads[0], payloads[1]]  # a fixed out-of-order delivery
    bob_state: cv.ClassicalRatchetState | None = None
    received = []
    for payload in payloads:
        _, prefix, ratchet_message = cv.split_classical_initial_message(payload)
        if bob_state is None:
            bob_result, signed = cv.accept_classical_handshake(bob, store, prefix)
            bob_state = cv.init_classical_ratchet_as_bob(bob_result, signed)
            bob_state, text = cv.classical_decrypt(bob_state, ratchet_message)
            cv.delete_used_classical_prekey(store, prefix)
        else:
            bob_state, text = cv.classical_decrypt(bob_state, ratchet_message)
        received.append(text)
    assert sorted(received) == sorted(texts)

    # Bob replies; Alice decrypts.
    assert bob_state is not None
    reply = cv.classical_encrypt(bob_state, b"hi alice")
    _, plaintext = cv.classical_decrypt(alice_state, reply)
    assert plaintext == b"hi alice"

    # The server only ever held ciphertext: no plaintext or key is in its database.
    database = (tmp_path / "server.db").read_bytes()
    for text in texts:
        assert text not in database
    assert result.session_key not in database
