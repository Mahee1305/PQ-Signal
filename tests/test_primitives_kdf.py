"""HKDF, HMAC and hash tests against RFC 5869, RFC 4231 and Wycheproof."""

import hashlib

import pytest

from pqsignal.primitives import kdf
from tests.helpers import load_vector_cases


@pytest.mark.parametrize("case", load_vector_cases("rfc5869_hkdf_sha256.json"))
def test_hkdf_rfc5869_sha256_vectors(case: dict[str, str]) -> None:
    salt = bytes.fromhex(case["salt"])
    prk = kdf.hkdf_extract(salt, bytes.fromhex(case["ikm"]), hash_name="sha256")
    assert prk.hex() == case["prk"]
    okm = kdf.hkdf_expand(prk, bytes.fromhex(case["info"]), int(case["length"]), "sha256")
    assert okm.hex() == case["okm"]


@pytest.mark.parametrize("case", load_vector_cases("wycheproof_hkdf_sha512.json"))
def test_hkdf_sha512_wycheproof(case: dict[str, str]) -> None:
    okm = kdf.hkdf_sha512(
        bytes.fromhex(case["salt"]),
        bytes.fromhex(case["ikm"]),
        bytes.fromhex(case["info"]),
        int(case["size"]),
    )
    assert okm.hex() == case["okm"]


@pytest.mark.parametrize("case", load_vector_cases("rfc4231_hmac_sha512.json"))
def test_hmac_sha512_rfc4231_vectors(case: dict[str, str]) -> None:
    mac = kdf.hmac_sha512(bytes.fromhex(case["key"]), bytes.fromhex(case["data"]))
    assert mac.hex() == case["mac"]


def test_hkdf_info_separates_outputs() -> None:
    first = kdf.hkdf_sha512(b"salt", b"secret", b"label one", 32)
    second = kdf.hkdf_sha512(b"salt", b"secret", b"label two", 32)
    assert first != second


def test_hkdf_rejects_impossible_lengths() -> None:
    with pytest.raises(ValueError):
        kdf.hkdf_sha512(b"", b"secret", b"", 0)
    with pytest.raises(ValueError):
        kdf.hkdf_sha512(b"", b"secret", b"", 255 * 64 + 1)


def test_hashes_match_hashlib() -> None:
    assert kdf.sha512(b"abc") == hashlib.sha512(b"abc").digest()
    assert kdf.sha256(b"abc") == hashlib.sha256(b"abc").digest()
