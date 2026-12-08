"""Hashing, HMAC and HKDF.

HKDF (RFC 5869) turns raw shared secrets into proper keys in two steps:

* Extract: PRK = HMAC(salt, input keying material). This concentrates the
  randomness of the inputs into one pseudorandom key.
* Expand: produce as many output bytes as needed from PRK, bound to a
  context string called "info". Different info strings give unrelated keys.

The steps are written out here, using the standard library's HMAC, so the
code reads exactly like the RFC.
"""

import hashlib
import hmac

# Hash used by every PQ-Signal key derivation.
DEFAULT_HASH = "sha512"

# HKDF can produce at most 255 hash-sized blocks (RFC 5869, section 2.3).
MAX_HKDF_BLOCKS = 255


def hkdf_extract(salt: bytes, ikm: bytes, hash_name: str = DEFAULT_HASH) -> bytes:
    """HKDF step 1: compress the input keying material into a pseudorandom key.

    An empty salt behaves exactly like a salt of zero bytes, as the RFC
    requires, because HMAC pads short keys with zeros.
    """
    return hmac.new(salt, ikm, hash_name).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int, hash_name: str = DEFAULT_HASH) -> bytes:
    """HKDF step 2: stretch a pseudorandom key into `length` bytes bound to `info`.

    Block i is HMAC(PRK, block(i-1) || info || i), and the output is the
    first `length` bytes of block(1) || block(2) || ...
    """
    hash_length = hashlib.new(hash_name).digest_size
    if not 0 < length <= MAX_HKDF_BLOCKS * hash_length:
        raise ValueError(f"HKDF cannot produce {length} bytes")

    output = b""
    previous_block = b""
    block_counter = 1
    while len(output) < length:
        previous_block = hmac.new(
            prk, previous_block + info + bytes([block_counter]), hash_name
        ).digest()
        output += previous_block
        block_counter += 1
    return output[:length]


def hkdf_sha512(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    """Run HKDF-SHA-512 (extract then expand). Used by every PQ-Signal key derivation.

    The important property for this project: if `ikm` is several secrets
    joined together, the output stays secret as long as at least one of
    those secrets is unknown to the attacker.
    """
    prk = hkdf_extract(salt, ikm)
    return hkdf_expand(prk, info, length)


def hmac_sha512(key: bytes, data: bytes) -> bytes:
    """Compute HMAC-SHA-512: a 64-byte tag that only holders of `key` can produce."""
    return hmac.new(key, data, hashlib.sha512).digest()


def sha512(data: bytes) -> bytes:
    """Compute the 64-byte SHA-512 hash of `data`."""
    return hashlib.sha512(data).digest()


def sha256(data: bytes) -> bytes:
    """Compute the 32-byte SHA-256 hash of `data` (used for replay-table entries)."""
    return hashlib.sha256(data).digest()
