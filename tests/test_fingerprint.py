"""Tests for fingerprints, safety numbers and the QR payload."""

from dataclasses import replace

from pqsignal.fingerprint import build_safety_qr_payload, compute_fingerprint, format_safety_number
from pqsignal.keys import generate_identity


def test_fingerprint_is_deterministic_and_64_bytes() -> None:
    identity = generate_identity("alice").public
    assert compute_fingerprint(identity) == compute_fingerprint(identity)
    assert len(compute_fingerprint(identity)) == 64


def test_fingerprint_covers_every_identity_key() -> None:
    identity = generate_identity("alice").public
    other = generate_identity("alice").public
    original = compute_fingerprint(identity)
    for changed in (
        replace(identity, user_id="alicf"),
        replace(identity, dh_public_key=other.dh_public_key),
        replace(identity, signing_public_key=other.signing_public_key),
        replace(identity, kem_public_key=other.kem_public_key),
    ):
        assert compute_fingerprint(changed) != original


def test_safety_number_is_the_same_on_both_sides() -> None:
    alice, bob = generate_identity("alice").public, generate_identity("bob").public
    assert format_safety_number(alice, bob) == format_safety_number(bob, alice)
    assert build_safety_qr_payload(alice, bob) == build_safety_qr_payload(bob, alice)


def test_safety_number_format() -> None:
    alice, bob = generate_identity("alice").public, generate_identity("bob").public
    groups = format_safety_number(alice, bob).split(" ")
    assert len(groups) == 12
    assert all(len(group) == 5 and group.isdigit() for group in groups)


def test_qr_payload_contains_full_fingerprints() -> None:
    alice, bob = generate_identity("alice").public, generate_identity("bob").public
    payload = build_safety_qr_payload(alice, bob)
    assert compute_fingerprint(alice) in payload
    assert compute_fingerprint(bob) in payload


def test_safety_number_changes_when_a_key_changes() -> None:
    alice, bob = generate_identity("alice").public, generate_identity("bob").public
    swapped_bob = replace(bob, kem_public_key=generate_identity("bob").public.kem_public_key)
    assert format_safety_number(alice, bob) != format_safety_number(alice, swapped_bob)
