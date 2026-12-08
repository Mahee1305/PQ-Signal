"""ML-KEM (FIPS 203): the post-quantum key encapsulation mechanism.

A KEM works differently from Diffie-Hellman:

* Encapsulate(encapsulation key) -> (ciphertext, shared secret). Anyone who
  knows the public encapsulation key can do this; the encapsulator chooses
  the secret.
* Decapsulate(decapsulation key, ciphertext) -> shared secret. Only the
  holder of the private decapsulation key can do this.

So a KEM authenticates the decapsulator, never the encapsulator. PQ-Signal
uses ML-KEM-1024 in the handshake and ML-KEM-768 in the ratchet.

ML-KEM uses "implicit rejection": decapsulating a corrupted ciphertext does
not raise an error but returns an unrelated pseudorandom secret. The later
authenticated decryption then fails, and an attacker learns nothing about
why.
"""

from dataclasses import dataclass

from pqsignal.constants import (
    ML_KEM_768_CIPHERTEXT_SIZE,
    ML_KEM_768_DECAPSULATION_KEY_SIZE,
    ML_KEM_768_ENCAPSULATION_KEY_SIZE,
    ML_KEM_768_NAME,
    ML_KEM_768_RANK,
    ML_KEM_1024_CIPHERTEXT_SIZE,
    ML_KEM_1024_DECAPSULATION_KEY_SIZE,
    ML_KEM_1024_ENCAPSULATION_KEY_SIZE,
    ML_KEM_1024_NAME,
    ML_KEM_1024_RANK,
    ML_KEM_ENCODED_POLYNOMIAL_SIZE,
    ML_KEM_KEYPAIR_SEED_SIZE,
    ML_KEM_MODULUS,
    ML_KEM_SHARED_SECRET_SIZE,
)
from pqsignal.errors import InvalidKeyError
from pqsignal.primitives.liboqs_loader import oqs

# Every 3 bytes of an encoded polynomial hold two 12-bit coefficients.
BYTES_PER_COEFFICIENT_PAIR = 3
TWELVE_BIT_MASK = 0x0FFF
BITS_PER_COEFFICIENT = 12


@dataclass(frozen=True)
class MlKemParameters:
    """The sizes that distinguish one ML-KEM parameter set from another."""

    name: str
    rank: int
    encapsulation_key_size: int
    decapsulation_key_size: int
    ciphertext_size: int


ML_KEM_768 = MlKemParameters(
    name=ML_KEM_768_NAME,
    rank=ML_KEM_768_RANK,
    encapsulation_key_size=ML_KEM_768_ENCAPSULATION_KEY_SIZE,
    decapsulation_key_size=ML_KEM_768_DECAPSULATION_KEY_SIZE,
    ciphertext_size=ML_KEM_768_CIPHERTEXT_SIZE,
)

ML_KEM_1024 = MlKemParameters(
    name=ML_KEM_1024_NAME,
    rank=ML_KEM_1024_RANK,
    encapsulation_key_size=ML_KEM_1024_ENCAPSULATION_KEY_SIZE,
    decapsulation_key_size=ML_KEM_1024_DECAPSULATION_KEY_SIZE,
    ciphertext_size=ML_KEM_1024_CIPHERTEXT_SIZE,
)


@dataclass(frozen=True)
class MlKemKeyPair:
    """A private decapsulation key and its public encapsulation key."""

    decapsulation_key: bytes
    encapsulation_key: bytes


@dataclass(frozen=True)
class MlKemEncapsulation:
    """What encapsulation produces: a ciphertext to send and a secret to keep."""

    ciphertext: bytes
    shared_secret: bytes


def generate_ml_kem_keypair(params: MlKemParameters) -> MlKemKeyPair:
    """Create a fresh random ML-KEM key pair."""
    with oqs.KeyEncapsulation(params.name) as kem:
        encapsulation_key = kem.generate_keypair()
        decapsulation_key = kem.export_secret_key()
    return MlKemKeyPair(decapsulation_key=decapsulation_key, encapsulation_key=encapsulation_key)


def generate_ml_kem_keypair_from_seed(params: MlKemParameters, seed: bytes) -> MlKemKeyPair:
    """Derive a key pair deterministically from a 64-byte seed (d || z in FIPS 203).

    The protocol never uses this. It exists so the tests can check our
    key generation against NIST's official vectors.
    """
    if len(seed) != ML_KEM_KEYPAIR_SEED_SIZE:
        raise InvalidKeyError(f"ML-KEM seed must be {ML_KEM_KEYPAIR_SEED_SIZE} bytes")
    with oqs.KeyEncapsulation(params.name) as kem:
        encapsulation_key = kem.generate_keypair_seed(seed)
        decapsulation_key = kem.export_secret_key()
    return MlKemKeyPair(decapsulation_key=decapsulation_key, encapsulation_key=encapsulation_key)


def validate_encapsulation_key(params: MlKemParameters, encapsulation_key: bytes) -> None:
    """Check an encapsulation key the way FIPS 203 requires before using it.

    The key is k encoded polynomials followed by a 32-byte seed. Each polynomial
    packs 256 coefficients into 12 bits each, so a 12-bit field could hold
    values up to 4095. Every coefficient must be below q = 3329; any other
    value means the key was not produced honestly. Raises InvalidKeyError.
    """
    if len(encapsulation_key) != params.encapsulation_key_size:
        raise InvalidKeyError(
            f"{params.name} encapsulation key must be {params.encapsulation_key_size} bytes"
        )
    encoded_polynomials = encapsulation_key[: params.rank * ML_KEM_ENCODED_POLYNOMIAL_SIZE]
    # Read the packed coefficients two at a time: 3 bytes -> two 12-bit numbers.
    for offset in range(0, len(encoded_polynomials), BYTES_PER_COEFFICIENT_PAIR):
        packed = int.from_bytes(
            encoded_polynomials[offset : offset + BYTES_PER_COEFFICIENT_PAIR], "little"
        )
        first_coefficient = packed & TWELVE_BIT_MASK
        second_coefficient = packed >> BITS_PER_COEFFICIENT
        if first_coefficient >= ML_KEM_MODULUS or second_coefficient >= ML_KEM_MODULUS:
            raise InvalidKeyError(f"{params.name} encapsulation key has a coefficient >= q")


def ml_kem_encapsulate(params: MlKemParameters, encapsulation_key: bytes) -> MlKemEncapsulation:
    """Encapsulate a fresh random secret to someone's public encapsulation key."""
    validate_encapsulation_key(params, encapsulation_key)
    with oqs.KeyEncapsulation(params.name) as kem:
        ciphertext, shared_secret = kem.encap_secret(encapsulation_key)
    return MlKemEncapsulation(ciphertext=ciphertext, shared_secret=shared_secret)


def ml_kem_decapsulate(
    params: MlKemParameters, decapsulation_key: bytes, ciphertext: bytes
) -> bytes:
    """Recover the shared secret from a ciphertext using our private key.

    A corrupted ciphertext of the right size returns an unrelated secret
    (implicit rejection) rather than raising, exactly as FIPS 203 specifies.
    """
    if len(decapsulation_key) != params.decapsulation_key_size:
        raise InvalidKeyError(f"{params.name} decapsulation key has the wrong size")
    if len(ciphertext) != params.ciphertext_size:
        raise InvalidKeyError(f"{params.name} ciphertext must be {params.ciphertext_size} bytes")
    with oqs.KeyEncapsulation(params.name, secret_key=decapsulation_key) as kem:
        shared_secret = kem.decap_secret(ciphertext)
    if len(shared_secret) != ML_KEM_SHARED_SECRET_SIZE:
        raise InvalidKeyError("ML-KEM returned a shared secret of the wrong size")
    return shared_secret
