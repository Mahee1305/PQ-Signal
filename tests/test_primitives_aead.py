"""AES-256-GCM tests against NIST CAVP and Wycheproof vectors."""

import pytest

from pqsignal.errors import DecryptionError
from pqsignal.primitives import aead
from tests.helpers import load_vector_cases


@pytest.mark.parametrize("case", load_vector_cases("nist_gcm_encrypt256.json"))
def test_aes256_gcm_nist_encrypt_vectors(case: dict[str, str]) -> None:
    output = aead.aes_256_gcm_encrypt(
        bytes.fromhex(case["key"]),
        bytes.fromhex(case["iv"]),
        bytes.fromhex(case["pt"]),
        bytes.fromhex(case["aad"]),
    )
    assert output.hex() == case["ct"] + case["tag"]


@pytest.mark.parametrize("case", load_vector_cases("nist_gcm_decrypt256.json"))
def test_aes256_gcm_nist_decrypt_vectors(case: dict[str, object]) -> None:
    def run() -> bytes:
        return aead.aes_256_gcm_decrypt(
            bytes.fromhex(str(case["key"])),
            bytes.fromhex(str(case["iv"])),
            bytes.fromhex(str(case["ct"]) + str(case["tag"])),
            bytes.fromhex(str(case["aad"])),
        )

    if case["fail"]:
        with pytest.raises(DecryptionError):
            run()
    else:
        assert run().hex() == case["pt"]


@pytest.mark.parametrize("case", load_vector_cases("wycheproof_aes256_gcm.json"))
def test_aes256_gcm_wycheproof(case: dict[str, str]) -> None:
    key, iv = bytes.fromhex(case["key"]), bytes.fromhex(case["iv"])
    aad, message = bytes.fromhex(case["aad"]), bytes.fromhex(case["msg"])
    sealed = bytes.fromhex(case["ct"] + case["tag"])
    if case["result"] == "invalid":
        with pytest.raises(DecryptionError):
            aead.aes_256_gcm_decrypt(key, iv, sealed, aad)
    else:
        assert aead.aes_256_gcm_encrypt(key, iv, message, aad) == sealed
        assert aead.aes_256_gcm_decrypt(key, iv, sealed, aad) == message


def test_tampered_associated_data_fails() -> None:
    key, nonce = bytes(32), bytes(12)
    sealed = aead.aes_256_gcm_encrypt(key, nonce, b"hello", b"header")
    with pytest.raises(DecryptionError):
        aead.aes_256_gcm_decrypt(key, nonce, sealed, b"HEADER")


def test_wrong_sizes_rejected() -> None:
    with pytest.raises(ValueError):
        aead.aes_256_gcm_encrypt(bytes(16), bytes(12), b"", b"")
    with pytest.raises(ValueError):
        aead.aes_256_gcm_encrypt(bytes(32), bytes(8), b"", b"")
