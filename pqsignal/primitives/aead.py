"""AES-256-GCM authenticated encryption.

AES-GCM encrypts the plaintext and also authenticates it together with some
"associated data" that stays readable (we use the message header). If a
single bit of the ciphertext or the associated data is changed, decryption
fails instead of returning altered data.

The one rule that must never be broken: a (key, nonce) pair must never be
used twice. PQ-Signal guarantees this because every message is encrypted
under its own fresh key, used exactly once.
"""

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pqsignal.constants import AES_256_KEY_SIZE, AES_GCM_NONCE_SIZE
from pqsignal.errors import DecryptionError


def _check_key_and_nonce(key: bytes, nonce: bytes) -> None:
    """Reject keys and nonces of the wrong size before they reach the library."""
    if len(key) != AES_256_KEY_SIZE:
        raise ValueError(f"AES-256 key must be {AES_256_KEY_SIZE} bytes")
    if len(nonce) != AES_GCM_NONCE_SIZE:
        raise ValueError(f"AES-GCM nonce must be {AES_GCM_NONCE_SIZE} bytes")


def aes_256_gcm_encrypt(
    key: bytes, nonce: bytes, plaintext: bytes, associated_data: bytes
) -> bytes:
    """Encrypt and authenticate. Returns the ciphertext followed by the 16-byte tag."""
    _check_key_and_nonce(key, nonce)
    return AESGCM(key).encrypt(nonce, plaintext, associated_data)


def aes_256_gcm_decrypt(
    key: bytes, nonce: bytes, ciphertext: bytes, associated_data: bytes
) -> bytes:
    """Check the tag and decrypt.

    Raises DecryptionError if the key is wrong or the ciphertext or the
    associated data was changed in any way.
    """
    _check_key_and_nonce(key, nonce)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
    except InvalidTag as error:
        raise DecryptionError("authentication tag does not match") from error
