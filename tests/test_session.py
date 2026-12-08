"""Tests for sessions: starting, repeated prefixes, replies and prekey consumption."""

import pytest

from pqsignal.constants import CONTENT_TYPE_TEXT
from pqsignal.errors import DecryptionError, PQSignalError, SessionError, UnknownPrekeyError
from pqsignal.session import (
    SessionStore,
    encrypt_for_peer,
    receive_message,
    select_active_session,
    start_session_as_alice,
)
from tests.helpers import START_TIME, TestUser, make_user, take_bundle


def open_session() -> tuple[TestUser, SessionStore, TestUser, SessionStore]:
    alice, bob = make_user("alice"), make_user("bob")
    alice_store, bob_store = SessionStore(), SessionStore()
    start_session_as_alice(alice_store, alice.identity, take_bundle(bob), START_TIME)
    return alice, alice_store, bob, bob_store


def deliver(receiver: TestUser, store: SessionStore, sender: str, data: bytes) -> bytes:
    """Deliver a text message and return its body."""
    result = receive_message(store, receiver.identity, receiver.prekeys, sender, data, START_TIME)
    assert result.message is not None
    return result.message.body


def test_first_messages_and_reply() -> None:
    alice, alice_store, bob, bob_store = open_session()
    first = encrypt_for_peer(alice_store, "bob", CONTENT_TYPE_TEXT, b"hi bob")
    assert deliver(bob, bob_store, "alice", first) == b"hi bob"
    reply = encrypt_for_peer(bob_store, "alice", CONTENT_TYPE_TEXT, b"hi alice")
    assert deliver(alice, alice_store, "bob", reply) == b"hi alice"
    # After Bob's reply, Alice stops attaching the prefix.
    assert select_active_session(alice_store, "bob").pending_prefix is None


def test_repeated_prefix_reuses_session() -> None:
    _, alice_store, bob, bob_store = open_session()
    messages = [
        encrypt_for_peer(alice_store, "bob", CONTENT_TYPE_TEXT, f"m{i}".encode()) for i in range(3)
    ]
    for index in [1, 0, 2]:
        assert deliver(bob, bob_store, "alice", messages[index]) == f"m{index}".encode()
    assert len(bob_store.sessions["alice"]) == 1


def test_one_time_prekeys_consumed_after_success() -> None:
    _, alice_store, bob, bob_store = open_session()
    before = len(bob.prekeys.one_time_prekeys)
    deliver(bob, bob_store, "alice", encrypt_for_peer(alice_store, "bob", CONTENT_TYPE_TEXT, b"x"))
    assert len(bob.prekeys.one_time_prekeys) == before - 1


def test_garbage_initial_message_does_not_burn_prekeys() -> None:
    _, alice_store, bob, bob_store = open_session()
    good = bytearray(encrypt_for_peer(alice_store, "bob", CONTENT_TYPE_TEXT, b"x"))
    good[-1] ^= 1  # corrupt the AES-GCM tag
    before = len(bob.prekeys.one_time_prekeys)
    with pytest.raises(DecryptionError):
        deliver(bob, bob_store, "alice", bytes(good))
    assert len(bob.prekeys.one_time_prekeys) == before
    assert bob_store.sessions == {}


def test_replayed_initial_message_after_session_loss_rejected() -> None:
    _, alice_store, bob, bob_store = open_session()
    first = encrypt_for_peer(alice_store, "bob", CONTENT_TYPE_TEXT, b"x")
    deliver(bob, bob_store, "alice", first)
    # Bob loses the session; the one-time prekey is already deleted.
    with pytest.raises(UnknownPrekeyError):
        deliver(bob, SessionStore(), "alice", first)


def test_prefix_from_wrong_sender_rejected() -> None:
    _, alice_store, bob, bob_store = open_session()
    first = encrypt_for_peer(alice_store, "bob", CONTENT_TYPE_TEXT, b"x")
    with pytest.raises(SessionError):
        deliver(bob, bob_store, "mallory", first)


def test_unknown_peer_rejected() -> None:
    _, _, bob, bob_store = open_session()
    with pytest.raises(SessionError):
        encrypt_for_peer(bob_store, "carol", CONTENT_TYPE_TEXT, b"x")
    with pytest.raises(PQSignalError):
        deliver(bob, bob_store, "carol", b"\x00\x00\x00\x01")
