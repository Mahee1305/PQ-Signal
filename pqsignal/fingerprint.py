"""Fingerprints and safety numbers.

A fingerprint is a SHA-512 hash over ALL of a user's public identity keys,
including the ML-KEM identity key. If the server ever swaps any of them, the
fingerprint changes.

Two users compare fingerprints to be sure they hold each other's real keys:

* The QR payload carries both full 64-byte fingerprints. Comparing it is
  secure even against Grover's algorithm (about 256-bit second-preimage
  security).
* The on-screen safety number is a shortened, human-readable version (60
  digits). It is convenient to read aloud, but gives classical-level
  security only, because Grover's algorithm halves the effective bits of a
  short fingerprint.
"""

from pqsignal.constants import (
    LABEL_FINGERPRINT,
    LABEL_SAFETY_QR,
    PROTOCOL_VERSION,
    SAFETY_NUMBER_BYTES_PER_USER,
    SAFETY_NUMBER_CHUNK_BYTES,
    SAFETY_NUMBER_CHUNK_DIGITS,
    SAFETY_NUMBER_CHUNK_MODULUS,
)
from pqsignal.encoding import encode_fields
from pqsignal.keys import IdentityPublicKeys
from pqsignal.primitives.kdf import sha512


def compute_fingerprint(identity: IdentityPublicKeys) -> bytes:
    """Hash a user's ID and every one of their public identity keys."""
    return sha512(
        encode_fields(
            [
                LABEL_FINGERPRINT,
                identity.user_id.encode(),
                identity.dh_public_key,
                identity.signing_public_key.ed25519_public_key,
                identity.signing_public_key.ml_dsa_public_key,
                identity.kem_public_key,
            ]
        )
    )


def _ordered_by_user_id(
    identity_a: IdentityPublicKeys, identity_b: IdentityPublicKeys
) -> tuple[IdentityPublicKeys, IdentityPublicKeys]:
    """Put the two identities in a fixed order, so both users compute the same result."""
    if identity_a.user_id <= identity_b.user_id:
        return identity_a, identity_b
    return identity_b, identity_a


def _digits_for_user(fingerprint: bytes) -> str:
    """Turn the first 30 bytes of a fingerprint into 30 digits, 5 bytes -> 5 digits at a time."""
    digits = []
    for offset in range(0, SAFETY_NUMBER_BYTES_PER_USER, SAFETY_NUMBER_CHUNK_BYTES):
        chunk = int.from_bytes(fingerprint[offset : offset + SAFETY_NUMBER_CHUNK_BYTES], "big")
        digits.append(str(chunk % SAFETY_NUMBER_CHUNK_MODULUS).zfill(SAFETY_NUMBER_CHUNK_DIGITS))
    return "".join(digits)


def format_safety_number(identity_a: IdentityPublicKeys, identity_b: IdentityPublicKeys) -> str:
    """The 60-digit number both users see, shown in groups of five digits."""
    first, second = _ordered_by_user_id(identity_a, identity_b)
    all_digits = _digits_for_user(compute_fingerprint(first)) + _digits_for_user(
        compute_fingerprint(second)
    )
    groups = [
        all_digits[start : start + SAFETY_NUMBER_CHUNK_DIGITS]
        for start in range(0, len(all_digits), SAFETY_NUMBER_CHUNK_DIGITS)
    ]
    return " ".join(groups)


def build_safety_qr_payload(
    identity_a: IdentityPublicKeys, identity_b: IdentityPublicKeys
) -> bytes:
    """The bytes to put in a QR code: both full fingerprints, in a fixed order."""
    first, second = _ordered_by_user_id(identity_a, identity_b)
    return encode_fields(
        [LABEL_SAFETY_QR, PROTOCOL_VERSION, compute_fingerprint(first), compute_fingerprint(second)]
    )
