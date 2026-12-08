"""Signature tests: Ed25519 (RFC 8032), ML-DSA-87 (NIST ACVP) and the hybrid of both."""

import pytest
from dilithium_py.ml_dsa import ML_DSA_87 as REFERENCE_ML_DSA_87

from pqsignal.constants import ML_DSA_87_PUBLIC_KEY_SIZE, ML_DSA_87_SIGNATURE_SIZE
from pqsignal.errors import SignatureError
from pqsignal.primitives import sig
from tests.helpers import load_vector_cases


@pytest.mark.parametrize("case", load_vector_cases("rfc8032_ed25519.json"))
def test_ed25519_rfc8032_vectors(case: dict[str, str]) -> None:
    keypair = sig.ed25519_keypair_from_private(bytes.fromhex(case["secret_key"]))
    assert keypair.public_key.hex() == case["public_key"]
    message = bytes.fromhex(case["message"])
    signature = sig.ed25519_sign(keypair.private_key, message)
    assert signature.hex() == case["signature"]
    sig.ed25519_verify(keypair.public_key, message, signature)


def test_ed25519_rejects_modified_message() -> None:
    keypair = sig.generate_ed25519_keypair()
    signature = sig.ed25519_sign(keypair.private_key, b"message")
    with pytest.raises(SignatureError):
        sig.ed25519_verify(keypair.public_key, b"messagE", signature)


def test_ed25519_rejects_wrong_sizes() -> None:
    keypair = sig.generate_ed25519_keypair()
    with pytest.raises(SignatureError):
        sig.ed25519_verify(keypair.public_key, b"m", b"short")


# ---------------------------------------------------------------------------
# ML-DSA-87 and the hybrid signature
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", load_vector_cases("acvp_ml_dsa_87_sigver.json"))
def test_ml_dsa_87_acvp_signature_verification(case: dict[str, object]) -> None:
    def verify() -> None:
        sig.ml_dsa_87_verify(
            bytes.fromhex(str(case["pk"])),
            bytes.fromhex(str(case["message"])),
            bytes.fromhex(str(case["signature"])),
            context=bytes.fromhex(str(case["context"])),
        )

    if case["testPassed"]:
        verify()
    else:
        with pytest.raises(SignatureError):
            verify()


def test_ml_dsa_87_interop_with_reference_implementation() -> None:
    message = b"interoperability check"
    # Reference signs; we verify.
    reference_pk, reference_sk = REFERENCE_ML_DSA_87.keygen()
    sig.ml_dsa_87_verify(reference_pk, message, REFERENCE_ML_DSA_87.sign(reference_sk, message))
    # We sign; the reference verifies.
    ours = sig.generate_ml_dsa_87_keypair()
    assert REFERENCE_ML_DSA_87.verify(
        ours.public_key, message, sig.ml_dsa_87_sign(ours.private_key, message)
    )


def test_ml_dsa_87_sizes() -> None:
    keypair = sig.generate_ml_dsa_87_keypair()
    assert len(keypair.public_key) == ML_DSA_87_PUBLIC_KEY_SIZE
    assert len(sig.ml_dsa_87_sign(keypair.private_key, b"m")) == ML_DSA_87_SIGNATURE_SIZE


def test_ml_dsa_87_rejects_modified_message() -> None:
    keypair = sig.generate_ml_dsa_87_keypair()
    signature = sig.ml_dsa_87_sign(keypair.private_key, b"message")
    with pytest.raises(SignatureError):
        sig.ml_dsa_87_verify(keypair.public_key, b"messagE", signature)


def test_hybrid_signature_round_trip() -> None:
    keypair = sig.generate_hybrid_signing_keypair()
    signature = sig.hybrid_sign(keypair, b"prekey")
    sig.hybrid_verify(keypair.public_key, b"prekey", signature)


def test_hybrid_verify_fails_if_only_ed25519_half_is_valid() -> None:
    keypair = sig.generate_hybrid_signing_keypair()
    signature = sig.hybrid_sign(keypair, b"prekey")
    other = sig.hybrid_sign(keypair, b"something else")
    broken = sig.HybridSignature(signature.ed25519_signature, other.ml_dsa_signature)
    with pytest.raises(SignatureError):
        sig.hybrid_verify(keypair.public_key, b"prekey", broken)


def test_hybrid_verify_fails_if_only_ml_dsa_half_is_valid() -> None:
    keypair = sig.generate_hybrid_signing_keypair()
    signature = sig.hybrid_sign(keypair, b"prekey")
    other = sig.hybrid_sign(keypair, b"something else")
    broken = sig.HybridSignature(other.ed25519_signature, signature.ml_dsa_signature)
    with pytest.raises(SignatureError):
        sig.hybrid_verify(keypair.public_key, b"prekey", broken)


def test_hybrid_signature_does_not_verify_under_another_key() -> None:
    signature = sig.hybrid_sign(sig.generate_hybrid_signing_keypair(), b"prekey")
    with pytest.raises(SignatureError):
        sig.hybrid_verify(sig.generate_hybrid_signing_keypair().public_key, b"prekey", signature)
