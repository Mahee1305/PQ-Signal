"""Tests for the Double Ratchet: round trips, ordering, limits and failure handling."""

import copy
from dataclasses import replace

import pytest

from pqsignal.constants import MAX_SKIP
from pqsignal.errors import DecryptionError, PQSignalError, SkippedMessageLimitError
from pqsignal.handshake import accept_handshake_as_bob, start_handshake_as_alice
from pqsignal.messages import RatchetMessage
from pqsignal.ratchet import (
    RatchetState,
    chain_step,
    decrypt_message,
    encrypt_message,
    init_ratchet_as_alice,
    init_ratchet_as_bob,
    root_step,
    root_step_bob_first,
)
from tests.helpers import make_user, take_bundle


def establish() -> tuple[RatchetState, RatchetState]:
    """Return (Alice's state, Bob's state) after Bob has decrypted Alice's first message."""
    alice, bob = make_user("alice"), make_user("bob")
    alice_hs = start_handshake_as_alice(alice.identity, take_bundle(bob))
    bob_hs = accept_handshake_as_bob(bob.identity, bob.prekeys, alice_hs.prefix)
    alice_state = init_ratchet_as_alice(
        alice_hs.session_key,
        alice_hs.transcript_hash,
        alice_hs.bob_signed_prekey_public,
        alice.identity.kem,
    )
    bob_state = init_ratchet_as_bob(
        bob_hs.session_key,
        bob_hs.transcript_hash,
        bob_hs.signed_prekey,
        alice.identity.public.kem_public_key,
    )
    result = decrypt_message(bob_state, encrypt_message(alice_state, b"hello"))
    assert result.plaintext == b"hello"
    return alice_state, result.state


def send(sender: RatchetState, receiver: RatchetState, text: bytes) -> RatchetState:
    """Send `text` from sender to receiver, check it arrived, return the receiver's new state."""
    result = decrypt_message(receiver, encrypt_message(sender, text))
    assert result.plaintext == text
    return result.state


def test_round_trip_many_turns() -> None:
    alice, bob = establish()
    for turn in range(8):
        for index in range(3):
            text = f"turn {turn} message {index}".encode()
            if turn % 2 == 0:
                alice = send(bob, alice, text)
            else:
                bob = send(alice, bob, text)


def test_chain_numbers_count_the_peers_chains() -> None:
    alice, bob = establish()
    assert bob.receiving_chain_count == 1
    alice = send(bob, alice, b"reply")
    assert alice.receiving_chain_count == 1
    result = decrypt_message(bob, encrypt_message(alice, b"again"))
    assert result.receiving_chain_number == 2


def test_out_of_order_delivery() -> None:
    alice, bob = establish()
    messages = [encrypt_message(alice, f"m{i}".encode()) for i in range(6)]
    for index in [4, 0, 5, 2, 1, 3]:
        result = decrypt_message(bob, messages[index])
        assert result.plaintext == f"m{index}".encode()
        bob = result.state


def test_late_message_from_previous_chain() -> None:
    alice, bob = establish()
    late = encrypt_message(alice, b"late")
    on_time = encrypt_message(alice, b"on time")
    bob = decrypt_message(bob, on_time).state
    alice = send(bob, alice, b"reply")  # Bob's new chain
    bob = send(alice, bob, b"new chain from alice")
    result = decrypt_message(bob, late)
    assert result.plaintext == b"late"
    assert result.receiving_chain_number == 1  # reported on the chain it was sent on


def test_rejects_beyond_max_skip() -> None:
    alice, bob = establish()
    for _ in range(MAX_SKIP + 1):
        encrypt_message(alice, b"skipped")
    with pytest.raises(SkippedMessageLimitError):
        decrypt_message(bob, encrypt_message(alice, b"too far"))


def test_failed_decrypt_leaves_state_unchanged() -> None:
    alice, bob = establish()
    good = encrypt_message(alice, b"good")
    tampered = RatchetMessage(good.header, good.ciphertext[:-1] + bytes([good.ciphertext[-1] ^ 1]))
    snapshot = repr(bob)
    with pytest.raises(DecryptionError):
        decrypt_message(bob, tampered)
    assert repr(bob) == snapshot
    assert decrypt_message(bob, good).plaintext == b"good"


def test_garbage_with_new_ratchet_key_leaves_state_unchanged() -> None:
    alice, bob = establish()
    message = encrypt_message(alice, b"x")
    fake = RatchetMessage(
        replace(message.header, ratchet_public_key=bytes(range(1, 33))), message.ciphertext
    )
    snapshot = repr(bob)
    with pytest.raises(DecryptionError):
        decrypt_message(bob, fake)
    assert repr(bob) == snapshot


@pytest.mark.parametrize("field_name", ["previous_chain_length", "message_number"])
def test_tampering_header_counters_fails(field_name: str) -> None:
    alice, bob = establish()
    message = encrypt_message(alice, b"payload")
    changed = replace(message.header, **{field_name: getattr(message.header, field_name) + 1})
    with pytest.raises(DecryptionError):
        decrypt_message(bob, RatchetMessage(changed, message.ciphertext))


def test_duplicate_message_rejected() -> None:
    alice, bob = establish()
    message = encrypt_message(alice, b"once")
    bob = decrypt_message(bob, message).state
    with pytest.raises(DecryptionError):
        decrypt_message(bob, message)


def test_message_from_another_session_rejected() -> None:
    alice_one, bob_one = establish()
    _, bob_two = establish()
    del bob_one
    with pytest.raises(DecryptionError):
        decrypt_message(bob_two, encrypt_message(alice_one, b"wrong session"))


def test_no_message_key_reused() -> None:
    alice, _ = establish()
    assert alice.sending_chain_key is not None
    chain, seen = alice.sending_chain_key, set()
    for _ in range(500):
        chain, message_key = chain_step(chain)
        assert message_key not in seen
        seen.add(message_key)


def test_old_chain_keys_cannot_be_recovered() -> None:
    # Forward secrecy of the symmetric ratchet: the state no longer holds old keys.
    alice, bob = establish()
    first = encrypt_message(alice, b"first")
    bob = decrypt_message(bob, first).state
    assert all(
        key[0] != first.header.ratchet_public_key or key[1] != 0 for key in bob.skipped_message_keys
    )


# ---------------------------------------------------------------------------
# Bob's first step: CT3 and the confirmation key
# ---------------------------------------------------------------------------


def test_bob_first_chain_carries_ct3_and_both_sides_get_the_confirmation_key() -> None:
    alice, bob = establish()
    reply = encrypt_message(bob, b"reply")
    assert reply.header.identity_ciphertext is not None
    alice = decrypt_message(alice, reply).state
    assert alice.confirmation_key == bob.confirmation_key is not None
    assert alice.identity_ciphertext == bob.identity_ciphertext
    # Alice's identity decapsulation key is deleted once CT3 has been processed.
    assert alice.identity_kem_decapsulation_key is None


def test_only_bob_first_chain_carries_ct3() -> None:
    alice, bob = establish()
    alice = send(bob, alice, b"bob chain 1")
    bob = send(alice, bob, b"alice chain 2")
    assert encrypt_message(bob, b"bob chain 2").header.identity_ciphertext is None


def test_bob_first_chain_without_ct3_rejected() -> None:
    alice, bob = establish()
    reply = encrypt_message(bob, b"reply")
    stripped = RatchetMessage(replace(reply.header, identity_ciphertext=None), reply.ciphertext)
    with pytest.raises(DecryptionError):
        decrypt_message(alice, stripped)


def test_wrong_identity_key_cannot_read_bob_reply() -> None:
    # Someone holding SK and every classical key but NOT Alice's IKK private key.
    alice_user, bob_user = make_user("alice"), make_user("bob")
    impostor_kem = make_user("impostor").identity.kem
    alice_hs = start_handshake_as_alice(alice_user.identity, take_bundle(bob_user))
    bob_hs = accept_handshake_as_bob(bob_user.identity, bob_user.prekeys, alice_hs.prefix)
    impostor = init_ratchet_as_alice(
        alice_hs.session_key,
        alice_hs.transcript_hash,
        alice_hs.bob_signed_prekey_public,
        replace(impostor_kem, encapsulation_key=alice_user.identity.kem.encapsulation_key),
    )
    bob = init_ratchet_as_bob(
        bob_hs.session_key,
        bob_hs.transcript_hash,
        bob_hs.signed_prekey,
        alice_user.identity.public.kem_public_key,
    )
    bob = decrypt_message(bob, encrypt_message(impostor, b"I am alice")).state
    with pytest.raises(DecryptionError):
        decrypt_message(impostor, encrypt_message(bob, b"secret for the real alice"))


# ---------------------------------------------------------------------------
# ML-KEM in every ratchet step
# ---------------------------------------------------------------------------


def test_every_header_carries_a_kem_key_and_new_chains_carry_a_ciphertext() -> None:
    alice, bob = establish()
    first_chain_message = encrypt_message(alice, b"x")
    assert first_chain_message.header.kem_encapsulation_key is not None
    assert first_chain_message.header.kem_ciphertext is None  # Alice's first chain
    reply = encrypt_message(bob, b"reply")
    assert reply.header.kem_ciphertext is not None


def test_decapsulation_key_deleted_after_use() -> None:
    alice, bob = establish()
    alice = send(bob, alice, b"bob chain")
    old_decapsulation_key = bob.own_ratchet.kem.decapsulation_key if bob.own_ratchet.kem else b""
    bob = send(alice, bob, b"alice chain 2 encapsulates to bob's key")
    assert old_decapsulation_key
    assert old_decapsulation_key not in repr(
        bob
    ).encode() and old_decapsulation_key.hex() not in repr(bob)
    assert bob.own_ratchet.kem is not None
    assert bob.own_ratchet.kem.decapsulation_key != old_decapsulation_key


def test_root_key_depends_on_kem_secret_and_ciphertext() -> None:
    base = root_step(bytes(32), bytes(32), b"\x01" * 32, bytes(64), b"\x02" * 1088)
    assert root_step(bytes(32), bytes(32), b"\x03" * 32, bytes(64), b"\x02" * 1088) != base
    assert root_step(bytes(32), bytes(32), b"\x01" * 32, bytes(64), b"\x04" * 1088) != base


def test_bob_first_step_uses_kem_and_identity_secrets() -> None:
    def derive(kem_secret: bytes, identity_secret: bytes) -> tuple[bytes, bytes, bytes]:
        return root_step_bob_first(
            bytes(32),
            bytes(32),
            kem_secret,
            identity_secret,
            bytes(64),
            bytes(1088),
            bytes(1568),
            bytes(1568),
        )

    base = derive(b"\x01" * 32, b"\x02" * 32)
    assert derive(b"\x09" * 32, b"\x02" * 32) != base
    assert derive(b"\x01" * 32, b"\x09" * 32) != base


def test_repeated_kem_fields_processed_once() -> None:
    alice, bob = establish()
    alice = send(bob, alice, b"one")
    chains_before = alice.receiving_chain_count
    alice = send(bob, alice, b"two")  # same chain, same ciphertext repeated
    assert alice.receiving_chain_count == chains_before


def test_lost_first_message_of_chain_still_heals() -> None:
    alice, bob = establish()
    alice = send(bob, alice, b"reply")
    lost = encrypt_message(alice, b"lost")
    second = encrypt_message(alice, b"second")
    del lost
    result = decrypt_message(bob, second)
    assert result.plaintext == b"second"


def test_out_of_order_across_kem_steps() -> None:
    alice, bob = establish()
    alice = send(bob, alice, b"reply")
    early = [encrypt_message(alice, f"early {i}".encode()) for i in range(3)]
    bob = decrypt_message(bob, early[2]).state
    alice = send(bob, alice, b"bob new chain")
    later = encrypt_message(alice, b"alice newest chain")
    bob = decrypt_message(bob, later).state
    for index in (0, 1):
        result = decrypt_message(bob, early[index])
        assert result.plaintext == f"early {index}".encode()
        bob = result.state


def test_malformed_peer_kem_key_rejected_without_state_change() -> None:
    alice, bob = establish()
    alice = send(bob, alice, b"reply")
    message = encrypt_message(alice, b"new chain")
    bad = RatchetMessage(
        replace(message.header, kem_encapsulation_key=b"\xff" * 1184), message.ciphertext
    )
    snapshot = repr(bob)
    with pytest.raises(PQSignalError):
        decrypt_message(bob, bad)
    assert repr(bob) == snapshot


def test_tampered_kem_ciphertext_fails() -> None:
    alice, bob = establish()
    alice = send(bob, alice, b"reply")
    message = encrypt_message(alice, b"new chain")
    assert message.header.kem_ciphertext is not None
    changed = bytearray(message.header.kem_ciphertext)
    changed[0] ^= 1
    bad = RatchetMessage(replace(message.header, kem_ciphertext=bytes(changed)), message.ciphertext)
    with pytest.raises(DecryptionError):
        decrypt_message(bob, bad)


def test_stolen_state_locked_out_after_one_round_trip() -> None:
    """A thief copies both states, then only watches.

    The stolen states hold each side's newest ratchet keys, so the thief can
    still read the next chain in each direction (both are encapsulated to
    stolen keys). Each side then makes a ratchet key the thief never saw, the
    other side encapsulates to it, and the thief is locked out for good.
    """
    alice, bob = establish()
    alice = send(bob, alice, b"before the theft")
    bob = send(alice, bob, b"still before")
    stolen_alice, stolen_bob = copy.deepcopy(alice), copy.deepcopy(bob)

    # Readable: Bob's next chain (encapsulated to Alice's stolen key) ...
    bob_next = encrypt_message(bob, b"bob after theft")
    stolen_alice = decrypt_message(stolen_alice, bob_next).state
    alice = decrypt_message(alice, bob_next).state
    # ... and Alice's next chain (encapsulated to Bob's stolen key).
    alice_next = encrypt_message(alice, b"alice after theft")
    stolen_bob = decrypt_message(stolen_bob, alice_next).state
    bob = decrypt_message(bob, alice_next).state

    # One round trip later: both directions use keys made after the theft.
    bob_healed = encrypt_message(bob, b"bob healed")
    with pytest.raises(DecryptionError):
        decrypt_message(stolen_alice, bob_healed)
    alice = decrypt_message(alice, bob_healed).state
    alice_healed = encrypt_message(alice, b"alice healed")
    with pytest.raises(DecryptionError):
        decrypt_message(stolen_bob, alice_healed)
    assert decrypt_message(bob, alice_healed).plaintext == b"alice healed"
