"""Digital signatures: Ed25519, ML-DSA-87, and the hybrid of the two.



A hybrid signature is an Ed25519 signature AND an ML-DSA-87 signature on the
same message. Both must verify. Forging one therefore requires breaking both
schemes: a quantum computer breaks Ed25519 but not ML-DSA, and a future
weakness in ML-DSA would not touch Ed25519.
"""

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from pqsignal.constants import (
    ED25519_PRIVATE_KEY_SIZE,
    ED25519_PUBLIC_KEY_SIZE,
    ED25519_SIGNATURE_SIZE,
    ML_DSA_87_NAME,
    ML_DSA_87_PUBLIC_KEY_SIZE,
    ML_DSA_87_SIGNATURE_SIZE,
)
from pqsignal.errors import InvalidKeyError, SignatureError
from pqsignal.primitives.liboqs_loader import oqs

# FIPS 204 lets a signer add a "context string" to every signature. PQ-Signal
# always uses the empty context; domain separation comes from our own labels.
EMPTY_CONTEXT = b""


@dataclass(frozen=True)
class Ed25519KeyPair:
   

    private_key: bytes
    public_key: bytes


@dataclass(frozen=True)
class MlDsaKeyPair:
   

    private_key: bytes
    public_key: bytes


@dataclass(frozen=True)
class HybridSigningPublicKey:
    

    ed25519_public_key: bytes
    ml_dsa_public_key: bytes


@dataclass(frozen=True)
class HybridSigningKeyPair:
    
    ed25519: Ed25519KeyPair
    ml_dsa: MlDsaKeyPair

    @property
    def public_key(self) -> HybridSigningPublicKey:
        """The public half, which other users see."""
        return HybridSigningPublicKey(
            ed25519_public_key=self.ed25519.public_key,
            ml_dsa_public_key=self.ml_dsa.public_key,
        )


@dataclass(frozen=True)
class HybridSignature:
    
    ed25519_signature: bytes
    ml_dsa_signature: bytes



# Ed25519


def generate_ed25519_keypair() -> Ed25519KeyPair:
    
    private_key = Ed25519PrivateKey.generate()
    return Ed25519KeyPair(
        private_key=private_key.private_bytes_raw(),
        public_key=private_key.public_key().public_bytes_raw(),
    )


def ed25519_keypair_from_private(private_key: bytes) -> Ed25519KeyPair:
    
    if len(private_key) != ED25519_PRIVATE_KEY_SIZE:
        raise InvalidKeyError(f"Ed25519 private key must be {ED25519_PRIVATE_KEY_SIZE} bytes")
    key = Ed25519PrivateKey.from_private_bytes(private_key)
    return Ed25519KeyPair(private_key=private_key, public_key=key.public_key().public_bytes_raw())


def ed25519_sign(private_key: bytes, message: bytes) -> bytes:
    
    return Ed25519PrivateKey.from_private_bytes(private_key).sign(message)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> None:
    
    if len(public_key) != ED25519_PUBLIC_KEY_SIZE or len(signature) != ED25519_SIGNATURE_SIZE:
        raise SignatureError("Ed25519 key or signature has the wrong size")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except InvalidSignature as error:
        raise SignatureError("Ed25519 signature is invalid") from error



# ML-DSA-87 (FIPS 204)



def generate_ml_dsa_87_keypair() -> MlDsaKeyPair:
    """Create a fresh random ML-DSA-87 key pair."""
    with oqs.Signature(ML_DSA_87_NAME) as signer:
        public_key = signer.generate_keypair()
        private_key = signer.export_secret_key()
    return MlDsaKeyPair(private_key=private_key, public_key=public_key)


def ml_dsa_87_sign(private_key: bytes, message: bytes, context: bytes = EMPTY_CONTEXT) -> bytes:
    """Sign a message with ML-DSA-87 (4627-byte signature).

    The context parameter exists so tests can use the official FIPS 204
    vectors, which include context strings. The protocol always leaves it
    empty.
    """
    with oqs.Signature(ML_DSA_87_NAME, secret_key=private_key) as signer:
        return signer.sign_with_ctx_str(message, context)


def ml_dsa_87_verify(
    public_key: bytes, message: bytes, signature: bytes, context: bytes = EMPTY_CONTEXT
) -> None:
    """Check an ML-DSA-87 signature. Raises SignatureError if it is not valid."""
    if len(public_key) != ML_DSA_87_PUBLIC_KEY_SIZE or len(signature) != ML_DSA_87_SIGNATURE_SIZE:
        raise SignatureError("ML-DSA-87 key or signature has the wrong size")
    with oqs.Signature(ML_DSA_87_NAME) as verifier:
        is_valid = verifier.verify_with_ctx_str(message, signature, context, public_key)
    if not is_valid:
        raise SignatureError("ML-DSA-87 signature is invalid")



# Hybrid: Ed25519 AND ML-DSA-87


def generate_hybrid_signing_keypair() -> HybridSigningKeyPair:
    return HybridSigningKeyPair(
        ed25519=generate_ed25519_keypair(),
        ml_dsa=generate_ml_dsa_87_keypair(),
    )


def hybrid_sign(keypair: HybridSigningKeyPair, message: bytes) -> HybridSignature:
    return HybridSignature(
        ed25519_signature=ed25519_sign(keypair.ed25519.private_key, message),
        ml_dsa_signature=ml_dsa_87_sign(keypair.ml_dsa.private_key, message),
    )


def hybrid_verify(
    public_key: HybridSigningPublicKey, message: bytes, signature: HybridSignature
) -> None:
    ed25519_verify(public_key.ed25519_public_key, message, signature.ed25519_signature)
    ml_dsa_87_verify(public_key.ml_dsa_public_key, message, signature.ml_dsa_signature)
