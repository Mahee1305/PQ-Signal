"""X25519 tests, including the RFC 7748 vectors."""

import pytest

from pqsignal.errors import InvalidKeyError
from pqsignal.primitives import dh
from tests.helpers import load_vector_cases

RFC7748 = load_vector_cases("rfc7748_x25519.json")


@pytest.mark.parametrize("case", RFC7748["scalar_mult"])
def test_x25519_rfc7748_scalar_multiplication(case: dict[str, str]) -> None:
    # X25519(scalar, u) computed as a "shared secret" between scalar and point u.
    output = dh.x25519_shared_secret(bytes.fromhex(case["scalar"]), bytes.fromhex(case["u"]))
    assert output.hex() == case["output"]


def test_x25519_rfc7748_alice_and_bob() -> None:
    vector = RFC7748["dh"]
    alice = dh.x25519_keypair_from_private(bytes.fromhex(vector["alice_private"]))
    bob = dh.x25519_keypair_from_private(bytes.fromhex(vector["bob_private"]))
    assert alice.public_key.hex() == vector["alice_public"]
    assert bob.public_key.hex() == vector["bob_public"]
    assert dh.x25519_shared_secret(alice.private_key, bob.public_key).hex() == vector["shared"]
    assert dh.x25519_shared_secret(bob.private_key, alice.public_key).hex() == vector["shared"]


def test_generated_keypairs_agree() -> None:
    alice, bob = dh.generate_x25519_keypair(), dh.generate_x25519_keypair()
    assert dh.x25519_shared_secret(alice.private_key, bob.public_key) == dh.x25519_shared_secret(
        bob.private_key, alice.public_key
    )


def test_generated_keypairs_are_fresh() -> None:
    assert dh.generate_x25519_keypair() != dh.generate_x25519_keypair()


def test_x25519_rejects_low_order_point() -> None:
    # The all-zero u-coordinate is a low-order point: the result would be all zeros.
    with pytest.raises(InvalidKeyError):
        dh.x25519_shared_secret(dh.generate_x25519_keypair().private_key, bytes(32))


def test_x25519_rejects_wrong_sizes() -> None:
    pair = dh.generate_x25519_keypair()
    with pytest.raises(InvalidKeyError):
        dh.x25519_shared_secret(pair.private_key, pair.public_key[:31])
    with pytest.raises(InvalidKeyError):
        dh.x25519_keypair_from_private(b"short")
