"""X25519 Diffie-Hellman key agreement.

X25519 lets two parties who each hold a private key and know the other's
public key compute the same 32-byte shared secret. It is the classical half
of every key agreement in PQ-Signal. A large quantum computer breaks it (Shor's
algorithm), which is why every X25519 output is always combined with an
ML-KEM secret.
"""

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from pqsignal.constants import X25519_KEY_SIZE
from pqsignal.errors import InvalidKeyError

ALL_ZERO_SHARED_SECRET = bytes(X25519_KEY_SIZE)


@dataclass(frozen=True)
class X25519KeyPair:
    """An X25519 private key and its matching public key, both 32 raw bytes."""

    private_key: bytes
    public_key: bytes


def generate_x25519_keypair() -> X25519KeyPair:
    """Create a fresh random X25519 key pair.

    The library draws the private key from the operating system's secure
    random number generator.
    """
    private_key = X25519PrivateKey.generate()
    return X25519KeyPair(
        private_key=private_key.private_bytes_raw(),
        public_key=private_key.public_key().public_bytes_raw(),
    )


def x25519_keypair_from_private(private_key: bytes) -> X25519KeyPair:
    """Rebuild a key pair from a stored 32-byte private key.

    Used when loading saved keys, and by tests that check published vectors.
    """
    if len(private_key) != X25519_KEY_SIZE:
        raise InvalidKeyError(f"X25519 private key must be {X25519_KEY_SIZE} bytes")
    key = X25519PrivateKey.from_private_bytes(private_key)
    return X25519KeyPair(private_key=private_key, public_key=key.public_key().public_bytes_raw())


def x25519_shared_secret(private_key: bytes, peer_public_key: bytes) -> bytes:
    """Compute the X25519 shared secret between our private key and a peer's public key.

    Raises InvalidKeyError if a key has the wrong size, or if the result is
    all zeros. An all-zero result happens when the peer's "public key" is a
    malicious low-order point: it forces the secret to a value the attacker
    knows, so it must never reach a key derivation.
    """
    if len(private_key) != X25519_KEY_SIZE or len(peer_public_key) != X25519_KEY_SIZE:
        raise InvalidKeyError(f"X25519 keys must be {X25519_KEY_SIZE} bytes")

    own_key = X25519PrivateKey.from_private_bytes(private_key)
    peer_key = X25519PublicKey.from_public_bytes(peer_public_key)
    try:
        shared_secret = own_key.exchange(peer_key)
    except ValueError as error:
        # The library itself refuses an all-zero result.
        raise InvalidKeyError("X25519 produced an all-zero shared secret") from error

    # Check again ourselves, so the protection does not depend on the library.
    if shared_secret == ALL_ZERO_SHARED_SECRET:
        raise InvalidKeyError("X25519 produced an all-zero shared secret")
    return shared_secret
