"""Tests for the handshake: key agreement, transcript binding, prekey handling and replay."""

from dataclasses import replace

import pytest

from pqsignal.constants import KEY_TYPE_PQ_LAST_RESORT_PREKEY
from pqsignal.errors import (
    DowngradeError,
    ReplayError,
    SignatureError,
    UnknownPrekeyError,
)
from pqsignal.handshake import (
    accept_handshake_as_bob,
    build_transcript_hash,
    consume_prekeys_after_success,
    start_handshake_as_alice,
)
from tests.helpers import make_user, take_bundle


@pytest.mark.parametrize(
    ("use_one_time", "use_pq_one_time"),
    [(True, True), (False, True), (True, False), (False, False)],
)
def test_alice_and_bob_derive_the_same_key(use_one_time: bool, use_pq_one_time: bool) -> None:
    alice, bob = make_user("alice"), make_user("bob")
    alice_side = start_handshake_as_alice(
        alice.identity, take_bundle(bob, use_one_time, use_pq_one_time)
    )
    bob_side = accept_handshake_as_bob(bob.identity, bob.prekeys, alice_side.prefix)
    assert alice_side.session_key == bob_side.session_key
    assert alice_side.transcript_hash == bob_side.transcript_hash
    assert len(alice_side.session_key) == 32


def test_pqxdh_with_pq_last_resort_fallback() -> None:
    alice, bob = make_user("alice"), make_user("bob", pq_one_time_count=0)
    alice_side = start_handshake_as_alice(alice.identity, take_bundle(bob))
    assert alice_side.prefix.pq_prekey_kind == KEY_TYPE_PQ_LAST_RESORT_PREKEY
    bob_side = accept_handshake_as_bob(bob.identity, bob.prekeys, alice_side.prefix)
    assert alice_side.session_key == bob_side.session_key


def test_handshakes_are_fresh() -> None:
    alice, bob = make_user("alice"), make_user("bob", one_time_count=0, pq_one_time_count=0)
    first = start_handshake_as_alice(alice.identity, take_bundle(bob))
    second = start_handshake_as_alice(alice.identity, take_bundle(bob))
    assert first.session_key != second.session_key


def test_transcript_changes_when_ct1_changes() -> None:
    alice, bob = make_user("alice"), make_user("bob")
    handshake = start_handshake_as_alice(alice.identity, take_bundle(bob))
    bundle = take_bundle(bob)
    assert bundle.pq_prekey is not None
    arguments = (
        bob.identity.public,
        bundle.signed_prekey.public_key,
        None,
        bundle.pq_prekey.public_key,
    )
    original = build_transcript_hash(handshake.prefix, *arguments)
    changed_ct = bytearray(handshake.prefix.pq_prekey_ciphertext)
    changed_ct[0] ^= 1
    changed = build_transcript_hash(
        replace(handshake.prefix, pq_prekey_ciphertext=bytes(changed_ct)), *arguments
    )
    assert original != changed


def test_bob_rejects_ct1_for_wrong_prekey_id() -> None:
    alice, bob = make_user("alice"), make_user("bob")
    handshake = start_handshake_as_alice(alice.identity, take_bundle(bob))
    other_id = max(bob.prekeys.pq_one_time_prekeys)
    assert other_id != handshake.prefix.pq_prekey_id
    tampered = replace(handshake.prefix, pq_prekey_id=other_id)
    bob_side = accept_handshake_as_bob(bob.identity, bob.prekeys, tampered)
    # Bob decapsulates CT1 with the wrong key: implicit rejection gives a different SK.
    assert bob_side.session_key != handshake.session_key


def test_bob_rejects_unknown_prekey_ids() -> None:
    alice, bob = make_user("alice"), make_user("bob")
    prefix = start_handshake_as_alice(alice.identity, take_bundle(bob)).prefix
    for tampered in (
        replace(prefix, signed_prekey_id=9999),
        replace(prefix, one_time_prekey_id=9999),
        replace(prefix, pq_prekey_id=9999),
    ):
        with pytest.raises(UnknownPrekeyError):
            accept_handshake_as_bob(bob.identity, bob.prekeys, tampered)


def test_one_time_prekeys_consumed_only_when_asked() -> None:
    alice, bob = make_user("alice"), make_user("bob")
    prefix = start_handshake_as_alice(alice.identity, take_bundle(bob)).prefix
    accept_handshake_as_bob(bob.identity, bob.prekeys, prefix)
    accept_handshake_as_bob(bob.identity, bob.prekeys, prefix)  # still available
    consume_prekeys_after_success(bob.prekeys, prefix)
    with pytest.raises(UnknownPrekeyError):
        accept_handshake_as_bob(bob.identity, bob.prekeys, prefix)


def test_last_resort_replay_rejected() -> None:
    alice, bob = make_user("alice"), make_user("bob", one_time_count=0, pq_one_time_count=0)
    prefix = start_handshake_as_alice(alice.identity, take_bundle(bob)).prefix
    accept_handshake_as_bob(bob.identity, bob.prekeys, prefix)
    consume_prekeys_after_success(bob.prekeys, prefix)
    with pytest.raises(ReplayError):
        accept_handshake_as_bob(bob.identity, bob.prekeys, prefix)


def test_alice_refuses_downgraded_bundle() -> None:
    alice, bob = make_user("alice"), make_user("bob")
    with pytest.raises(DowngradeError):
        start_handshake_as_alice(alice.identity, replace(take_bundle(bob), pq_prekey=None))


def test_alice_refuses_bundle_signed_by_someone_else() -> None:
    alice, bob, mallory = make_user("alice"), make_user("bob"), make_user("mallory")
    bundle = replace(take_bundle(bob), signed_prekey=take_bundle(mallory).signed_prekey)
    with pytest.raises(SignatureError):
        start_handshake_as_alice(alice.identity, bundle)


def test_ct2_changes_the_session_key_and_transcript() -> None:
    alice, bob = make_user("alice"), make_user("bob")
    handshake = start_handshake_as_alice(alice.identity, take_bundle(bob))
    changed = bytearray(handshake.prefix.identity_ciphertext)
    changed[0] ^= 1
    bob_side = accept_handshake_as_bob(
        bob.identity, bob.prekeys, replace(handshake.prefix, identity_ciphertext=bytes(changed))
    )
    assert bob_side.transcript_hash != handshake.transcript_hash
    assert bob_side.session_key != handshake.session_key


def test_substituted_bob_identity_kem_key_breaks_the_session() -> None:
    # The server swaps Bob's IKK for its own: Bob cannot recover SS2.
    alice, bob, mallory = make_user("alice"), make_user("bob"), make_user("mallory")
    bundle = take_bundle(bob)
    swapped_identity = replace(
        bundle.identity, kem_public_key=mallory.identity.kem.encapsulation_key
    )
    handshake = start_handshake_as_alice(alice.identity, replace(bundle, identity=swapped_identity))
    bob_side = accept_handshake_as_bob(bob.identity, bob.prekeys, handshake.prefix)
    assert bob_side.session_key != handshake.session_key
