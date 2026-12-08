"""Tests for Alice's post-quantum confirmation, retroactive verification and session rules."""

import pytest

from pqsignal.constants import (
    CONFIRMATION_TIMEOUT_SECONDS,
    CONTENT_TYPE_CONTROL,
    CONTENT_TYPE_TEXT,
    MAX_UNCONFIRMED_SESSIONS_PER_PEER,
)
from pqsignal.errors import ConfirmationError, DecryptionError, PQSignalError, SessionError
from pqsignal.keys import IdentityKeyPair
from pqsignal.messages import RatchetMessage, encode_plaintext, serialize_wire_message
from pqsignal.primitives.kem import MlKemKeyPair
from pqsignal.primitives.sig import HybridSigningKeyPair, MlDsaKeyPair
from pqsignal.ratchet import encrypt_message
from pqsignal.session import (
    ReceiveResult,
    SessionStatus,
    SessionStore,
    check_all_confirmation_timeouts,
    compute_confirmation_tag,
    encrypt_for_peer,
    encrypt_for_session,
    receive_message,
    select_active_session,
    start_session_as_alice,
)
from tests.helpers import START_TIME, TestUser, make_user, take_bundle


class Conversation:
    """Alice and Bob with their session stores, and helpers to pass messages."""

    def __init__(self) -> None:
        self.alice, self.bob = make_user("alice"), make_user("bob", 4, 4)
        self.alice_store, self.bob_store = SessionStore(), SessionStore()
        start_session_as_alice(
            self.alice_store, self.alice.identity, take_bundle(self.bob), START_TIME
        )

    def alice_sends(self, text: bytes, content_type: bytes = CONTENT_TYPE_TEXT) -> bytes:
        return encrypt_for_peer(self.alice_store, "bob", content_type, text)

    def bob_sends(self, text: bytes, content_type: bytes = CONTENT_TYPE_TEXT) -> bytes:
        return encrypt_for_peer(self.bob_store, "alice", content_type, text)

    def bob_receives(self, data: bytes, now: float = START_TIME) -> ReceiveResult:
        return receive_message(
            self.bob_store, self.bob.identity, self.bob.prekeys, "alice", data, now
        )

    def alice_receives(self, data: bytes) -> ReceiveResult:
        return receive_message(
            self.alice_store, self.alice.identity, self.alice.prekeys, "bob", data, START_TIME
        )

    def bob_session_status(self) -> SessionStatus:
        return select_active_session(self.bob_store, "alice").status


def test_full_confirmation_flow_with_retroactive_verification() -> None:
    c = Conversation()
    first = c.bob_receives(c.alice_sends(b"hi bob"))
    assert first.new_session and first.automatic_reply_due
    assert first.message is not None and not first.message.verified
    assert c.bob_session_status() is SessionStatus.UNCONFIRMED

    # Bob's automatic reply carries CT3; Alice's automatic confirmation carries the tag.
    reply = c.alice_receives(c.bob_sends(b"", CONTENT_TYPE_CONTROL))
    assert reply.automatic_reply_due
    confirmation = c.bob_receives(c.alice_sends(b"", CONTENT_TYPE_CONTROL))
    assert confirmation.message is None  # control messages are not shown
    assert c.bob_session_status() is SessionStatus.CONFIRMED
    # The earlier, unverified message is now verified.
    assert first.message.verified


def test_bob_messages_are_verified_on_alice_side() -> None:
    c = Conversation()
    c.bob_receives(c.alice_sends(b"hi"))
    result = c.alice_receives(c.bob_sends(b"hello alice"))
    assert result.message is not None and result.message.verified
    assert select_active_session(c.alice_store, "bob").status is SessionStatus.CONFIRMED


def test_late_pre_reply_message_accepted_unverified_then_verified_after_confirmation() -> None:
    c = Conversation()
    early = c.alice_sends(b"early")
    late = c.alice_sends(b"late")
    c.bob_receives(early)
    c.alice_receives(c.bob_sends(b"reply"))
    c.bob_receives(c.alice_sends(b"confirmed message"))
    assert c.bob_session_status() is SessionStatus.CONFIRMED
    # The late first-chain message arrives after confirmation: no tag needed, verified.
    result = c.bob_receives(late)
    assert result.message is not None and result.message.verified


def test_late_pre_reply_message_before_confirmation_is_unverified() -> None:
    c = Conversation()
    early, late = c.alice_sends(b"early"), c.alice_sends(b"late")
    c.bob_receives(early)
    result = c.bob_receives(late)
    assert result.message is not None and not result.message.verified
    assert c.bob_session_status() is SessionStatus.UNCONFIRMED


def _alice_chain_two_message(c: Conversation, tag: bytes | None) -> bytes:
    """Make Alice send on her first post-CT3 chain with a chosen tag."""
    session = select_active_session(c.alice_store, "bob")
    message: RatchetMessage = encrypt_message(
        session.ratchet, encode_plaintext(CONTENT_TYPE_TEXT, b"x"), confirmation_tag=tag
    )
    return serialize_wire_message(message)


def test_missing_tag_on_post_ct3_chain_fails_session() -> None:
    c = Conversation()
    c.bob_receives(c.alice_sends(b"hi"))
    c.alice_receives(c.bob_sends(b"reply"))
    with pytest.raises(ConfirmationError):
        c.bob_receives(_alice_chain_two_message(c, tag=None))
    assert c.bob_session_status() is SessionStatus.FAILED
    with pytest.raises(SessionError):
        c.bob_sends(b"anything")


def test_wrong_tag_on_post_ct3_chain_fails_session() -> None:
    c = Conversation()
    c.bob_receives(c.alice_sends(b"hi"))
    c.alice_receives(c.bob_sends(b"reply"))
    with pytest.raises(ConfirmationError):
        c.bob_receives(_alice_chain_two_message(c, tag=bytes(64)))
    assert c.bob_session_status() is SessionStatus.FAILED


def test_tag_from_another_session_rejected() -> None:
    c = Conversation()
    c.bob_receives(c.alice_sends(b"hi"))
    c.alice_receives(c.bob_sends(b"reply"))
    ratchet = select_active_session(c.alice_store, "bob").ratchet
    assert ratchet.confirmation_key is not None and ratchet.identity_ciphertext is not None
    other_session_tag = compute_confirmation_tag(
        ratchet.confirmation_key, bytes(64), ratchet.identity_ciphertext
    )
    with pytest.raises(ConfirmationError):
        c.bob_receives(_alice_chain_two_message(c, tag=other_session_tag))


def test_garbage_message_never_fails_session() -> None:
    c = Conversation()
    c.bob_receives(c.alice_sends(b"hi"))
    c.alice_receives(c.bob_sends(b"reply"))
    corrupted = bytearray(c.alice_sends(b"confirming"))
    corrupted[-3] ^= 1
    with pytest.raises(DecryptionError):
        c.bob_receives(bytes(corrupted))
    assert c.bob_session_status() is SessionStatus.UNCONFIRMED
    with pytest.raises(PQSignalError):
        c.bob_receives(b"\x00\x00\x00\x01x")
    assert c.bob_session_status() is SessionStatus.UNCONFIRMED


def test_unconfirmed_session_times_out_and_can_still_confirm_later() -> None:
    c = Conversation()
    c.bob_receives(c.alice_sends(b"hi"))
    check_all_confirmation_timeouts(c.bob_store, START_TIME + CONFIRMATION_TIMEOUT_SECONDS)
    assert c.bob_session_status() is SessionStatus.TIMED_OUT
    # The real Alice was only offline: her confirmation still works.
    c.alice_receives(c.bob_sends(b"reply"))
    c.bob_receives(c.alice_sends(b"back online"), now=START_TIME + 2 * CONFIRMATION_TIMEOUT_SECONDS)
    assert c.bob_session_status() is SessionStatus.CONFIRMED


def make_impostor_identity(alice: TestUser) -> IdentityKeyPair:
    """An attacker who recovered Alice's classical private keys (as Shor would) but
    cannot know her ML-KEM or ML-DSA private keys."""
    attacker = make_user("attacker").identity
    real = alice.identity
    return IdentityKeyPair(
        user_id="alice",
        dh=real.dh,  # broken by Shor
        signing=HybridSigningKeyPair(
            ed25519=real.signing.ed25519,  # broken by Shor
            ml_dsa=MlDsaKeyPair(
                attacker.signing.ml_dsa.private_key, real.signing.ml_dsa.public_key
            ),
        ),
        kem=MlKemKeyPair(attacker.kem.decapsulation_key, real.kem.encapsulation_key),
    )


def test_impersonator_with_all_classical_secrets_cannot_read_bob_reply() -> None:
    c = Conversation()
    impostor_store = SessionStore()
    start_session_as_alice(
        impostor_store, make_impostor_identity(c.alice), take_bundle(c.bob), START_TIME
    )
    forged = encrypt_for_peer(impostor_store, "bob", CONTENT_TYPE_TEXT, b"I am alice, send money")
    result = c.bob_receives(forged)
    # Bob accepts the message, but only as UNVERIFIED.
    assert result.message is not None and not result.message.verified
    reply = c.bob_sends(b"", CONTENT_TYPE_CONTROL)
    with pytest.raises(DecryptionError):
        receive_message(impostor_store, c.alice.identity, c.alice.prekeys, "bob", reply, START_TIME)
    # Confirmation never comes: the session times out, which is the impersonation warning.
    check_all_confirmation_timeouts(c.bob_store, START_TIME + CONFIRMATION_TIMEOUT_SECONDS)
    assert c.bob_session_status() is SessionStatus.TIMED_OUT


def test_second_session_does_not_replace_confirmed_one() -> None:
    c = Conversation()
    c.bob_receives(c.alice_sends(b"hi"))
    c.alice_receives(c.bob_sends(b"reply"))
    c.bob_receives(c.alice_sends(b"confirm"))
    confirmed_id = select_active_session(c.bob_store, "alice").session_id

    impostor_store = SessionStore()
    start_session_as_alice(
        impostor_store, make_impostor_identity(c.alice), take_bundle(c.bob), START_TIME
    )
    c.bob_receives(encrypt_for_peer(impostor_store, "bob", CONTENT_TYPE_TEXT, b"new session"))
    assert len(c.bob_store.sessions["alice"]) == 2
    assert select_active_session(c.bob_store, "alice").session_id == confirmed_id


def test_new_session_becomes_active_once_confirmed() -> None:
    c = Conversation()
    c.bob_receives(c.alice_sends(b"hi"))
    c.alice_receives(c.bob_sends(b"reply"))
    c.bob_receives(c.alice_sends(b"confirm"))
    old_id = select_active_session(c.bob_store, "alice").session_id

    # Alice starts a fresh session (for example after reinstalling).
    new_alice_store = SessionStore()
    start_session_as_alice(new_alice_store, c.alice.identity, take_bundle(c.bob), START_TIME)
    created = c.bob_receives(encrypt_for_peer(new_alice_store, "bob", CONTENT_TYPE_TEXT, b"new"))
    assert select_active_session(c.bob_store, "alice").session_id == old_id
    reply = encrypt_for_session(created.session, CONTENT_TYPE_CONTROL, b"")
    receive_message(new_alice_store, c.alice.identity, c.alice.prekeys, "bob", reply, START_TIME)
    c.bob_receives(encrypt_for_peer(new_alice_store, "bob", CONTENT_TYPE_CONTROL, b""))
    assert select_active_session(c.bob_store, "alice").session_id == created.session.session_id


def test_unconfirmed_session_cap_enforced() -> None:
    c = Conversation()
    c.bob = make_user("bob", 10, 10)
    for _ in range(MAX_UNCONFIRMED_SESSIONS_PER_PEER):
        store = SessionStore()
        start_session_as_alice(store, c.alice.identity, take_bundle(c.bob), START_TIME)
        c.bob_receives(encrypt_for_peer(store, "bob", CONTENT_TYPE_TEXT, b"x"))
    store = SessionStore()
    start_session_as_alice(store, c.alice.identity, take_bundle(c.bob), START_TIME)
    with pytest.raises(SessionError):
        c.bob_receives(encrypt_for_peer(store, "bob", CONTENT_TYPE_TEXT, b"one too many"))


def test_alice_stops_auto_confirming_once_confirmation_sent() -> None:
    c = Conversation()
    c.bob_receives(c.alice_sends(b"hi"))
    first_reply, second_reply = c.bob_sends(b"one"), c.bob_sends(b"two")
    assert c.alice_receives(first_reply).automatic_reply_due
    c.alice_sends(b"user message carries the tag")
    assert not c.alice_receives(second_reply).automatic_reply_due


def test_impostor_presents_alices_real_public_identity() -> None:
    # The attack is meaningful: Bob sees exactly Alice's public keys and safety number.
    c = Conversation()
    assert make_impostor_identity(c.alice).public == c.alice.identity.public
