"""Tests for identities, prekeys, prekey signatures, bundle verification and the prekey store."""

from dataclasses import replace

import pytest

from pqsignal.constants import (
    KEY_TYPE_PQ_LAST_RESORT_PREKEY,
    KEY_TYPE_PQ_ONE_TIME_PREKEY,
    KEY_TYPE_SIGNED_PREKEY,
    SIGNED_PREKEY_GRACE_SECONDS,
    SIGNED_PREKEY_ROTATION_SECONDS,
)
from pqsignal.errors import (
    DowngradeError,
    InvalidKeyError,
    ReplayError,
    SignatureError,
    UnknownPrekeyError,
)
from pqsignal.keys import (
    check_replay,
    consume_one_time_prekeys,
    current_last_resort_prekey,
    current_signed_prekey,
    expire_old_signed_prekeys,
    find_one_time_prekey,
    find_pq_prekey,
    find_signed_prekey,
    record_replay,
    rotate_signed_prekeys,
    verify_bundle,
    verify_prekey_signature,
)
from pqsignal.primitives.sig import HybridSignature
from tests.helpers import START_TIME, make_user, take_bundle


def test_valid_bundle_verifies() -> None:
    bob = make_user("bob")
    verified = verify_bundle(take_bundle(bob))
    assert verified.pq_prekey.kind == KEY_TYPE_PQ_ONE_TIME_PREKEY


def test_bundle_with_last_resort_prekey_verifies() -> None:
    bob = make_user("bob", pq_one_time_count=0)
    assert verify_bundle(take_bundle(bob)).pq_prekey.kind == KEY_TYPE_PQ_LAST_RESORT_PREKEY


def test_alice_refuses_bundle_without_pq_prekey() -> None:
    bundle = replace(take_bundle(make_user("bob")), pq_prekey=None)
    with pytest.raises(DowngradeError):
        verify_bundle(bundle)


def test_alice_refuses_bundle_with_classical_signature_only() -> None:
    bundle = take_bundle(make_user("bob"))
    mallory = make_user("mallory")
    forged_half = take_bundle(mallory).signed_prekey.signature.ml_dsa_signature
    signed = bundle.signed_prekey
    broken = replace(
        signed, signature=HybridSignature(signed.signature.ed25519_signature, forged_half)
    )
    with pytest.raises(SignatureError):
        verify_bundle(replace(bundle, signed_prekey=broken))


def test_swapped_signed_prekey_rejected() -> None:
    bundle = take_bundle(make_user("bob"))
    other = take_bundle(make_user("bob")).signed_prekey
    with pytest.raises(SignatureError):
        verify_bundle(
            replace(
                bundle, signed_prekey=replace(bundle.signed_prekey, public_key=other.public_key)
            )
        )


def test_swapped_pq_prekey_rejected() -> None:
    bundle = take_bundle(make_user("bob"))
    assert bundle.pq_prekey is not None
    other = take_bundle(make_user("bob")).pq_prekey
    assert other is not None
    swapped = replace(bundle.pq_prekey, public_key=other.public_key)
    with pytest.raises(SignatureError):
        verify_bundle(replace(bundle, pq_prekey=swapped))


def test_signature_bound_to_key_type() -> None:
    # A one-time PQ prekey's signature must not verify as a last-resort prekey.
    bundle = take_bundle(make_user("bob"))
    assert bundle.pq_prekey is not None
    relabelled = replace(bundle.pq_prekey, kind=KEY_TYPE_PQ_LAST_RESORT_PREKEY)
    with pytest.raises(SignatureError):
        verify_bundle(replace(bundle, pq_prekey=relabelled))


def test_signature_bound_to_key_id() -> None:
    bundle = take_bundle(make_user("bob"))
    with pytest.raises(SignatureError):
        verify_bundle(replace(bundle, signed_prekey=replace(bundle.signed_prekey, key_id=999)))


def test_unknown_pq_kind_rejected() -> None:
    bundle = take_bundle(make_user("bob"))
    assert bundle.pq_prekey is not None
    with pytest.raises(SignatureError):
        verify_bundle(replace(bundle, pq_prekey=replace(bundle.pq_prekey, kind=b"\x09")))


def test_malformed_identity_kem_key_rejected() -> None:
    bundle = take_bundle(make_user("bob"))
    bad_identity = replace(bundle.identity, kem_public_key=b"\xff" * 1568)
    with pytest.raises(InvalidKeyError):
        verify_bundle(replace(bundle, identity=bad_identity))


def test_prekey_signature_verifies_directly() -> None:
    bob = make_user("bob")
    spk = current_signed_prekey(bob.prekeys)
    verify_prekey_signature(
        bob.identity.signing.public_key,
        KEY_TYPE_SIGNED_PREKEY,
        spk.key_id,
        spk.keypair.public_key,
        spk.signature,
    )


def test_key_ids_are_unique_across_kinds() -> None:
    store = make_user("bob", 3, 3).prekeys
    ids = (
        list(store.signed_prekeys)
        + list(store.last_resort_prekeys)
        + list(store.one_time_prekeys)
        + list(store.pq_one_time_prekeys)
    )
    assert len(ids) == len(set(ids))


def test_find_and_consume_prekeys() -> None:
    store = make_user("bob").prekeys
    one_time_id = min(store.one_time_prekeys)
    pq_id = min(store.pq_one_time_prekeys)
    find_one_time_prekey(store, one_time_id)
    find_pq_prekey(store, KEY_TYPE_PQ_ONE_TIME_PREKEY, pq_id)
    consume_one_time_prekeys(store, one_time_id, KEY_TYPE_PQ_ONE_TIME_PREKEY, pq_id)
    with pytest.raises(UnknownPrekeyError):
        find_one_time_prekey(store, one_time_id)
    with pytest.raises(UnknownPrekeyError):
        find_pq_prekey(store, KEY_TYPE_PQ_ONE_TIME_PREKEY, pq_id)


def test_consuming_last_resort_does_not_delete_it() -> None:
    store = make_user("bob").prekeys
    last_resort = current_last_resort_prekey(store)
    consume_one_time_prekeys(store, None, KEY_TYPE_PQ_LAST_RESORT_PREKEY, last_resort.key_id)
    assert find_pq_prekey(store, KEY_TYPE_PQ_LAST_RESORT_PREKEY, last_resort.key_id)


def test_replay_table() -> None:
    store = make_user("bob").prekeys
    key_id = current_last_resort_prekey(store).key_id
    check_replay(store, key_id, b"digest")
    record_replay(store, key_id, b"digest")
    with pytest.raises(ReplayError):
        check_replay(store, key_id, b"digest")
    check_replay(store, key_id, b"another digest")


def test_rotation_keeps_old_keys_for_grace_period_then_deletes_them() -> None:
    bob = make_user("bob")
    store = bob.prekeys
    old_signed = current_signed_prekey(store).key_id
    old_last_resort = current_last_resort_prekey(store).key_id
    record_replay(store, old_last_resort, b"digest")

    assert not rotate_signed_prekeys(store, bob.identity, START_TIME + 1)
    rotated_at = START_TIME + SIGNED_PREKEY_ROTATION_SECONDS
    assert rotate_signed_prekeys(store, bob.identity, rotated_at)
    assert current_signed_prekey(store).key_id != old_signed

    # During the grace period, in-flight messages can still use the old keys.
    expire_old_signed_prekeys(store, rotated_at + SIGNED_PREKEY_GRACE_SECONDS - 1)
    find_signed_prekey(store, old_signed)
    find_pq_prekey(store, KEY_TYPE_PQ_LAST_RESORT_PREKEY, old_last_resort)

    # Afterwards the keys are gone, together with the replay table.
    expire_old_signed_prekeys(store, rotated_at + SIGNED_PREKEY_GRACE_SECONDS)
    with pytest.raises(UnknownPrekeyError):
        find_signed_prekey(store, old_signed)
    with pytest.raises(UnknownPrekeyError):
        check_replay(store, old_last_resort, b"digest")
