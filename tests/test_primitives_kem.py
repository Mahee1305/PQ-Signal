"""ML-KEM tests: NIST ACVP vectors, a cross-check with kyber-py, and properties."""

import pytest
from kyber_py.ml_kem import ML_KEM_768 as REFERENCE_ML_KEM_768
from kyber_py.ml_kem import ML_KEM_1024 as REFERENCE_ML_KEM_1024

from pqsignal.errors import InvalidKeyError
from pqsignal.primitives import kem
from tests.helpers import load_vector_cases

PARAMETERS = {"ML-KEM-768": kem.ML_KEM_768, "ML-KEM-1024": kem.ML_KEM_1024}
REFERENCE = {"ML-KEM-768": REFERENCE_ML_KEM_768, "ML-KEM-1024": REFERENCE_ML_KEM_1024}


@pytest.mark.parametrize("case", load_vector_cases("acvp_ml_kem_keygen.json"))
def test_ml_kem_acvp_key_generation(case: dict[str, str]) -> None:
    params = PARAMETERS[case["parameterSet"]]
    seed = bytes.fromhex(case["d"]) + bytes.fromhex(case["z"])
    keypair = kem.generate_ml_kem_keypair_from_seed(params, seed)
    assert keypair.encapsulation_key.hex() == case["ek"].lower()
    assert keypair.decapsulation_key.hex() == case["dk"].lower()


@pytest.mark.parametrize("case", load_vector_cases("acvp_ml_kem_decaps.json"))
def test_ml_kem_acvp_decapsulation(case: dict[str, str]) -> None:
    # Covers valid ciphertexts and modified ones (implicit rejection values).
    params = PARAMETERS[case["parameterSet"]]
    secret = kem.ml_kem_decapsulate(params, bytes.fromhex(case["dk"]), bytes.fromhex(case["c"]))
    assert secret.hex() == case["k"].lower()


@pytest.mark.parametrize("case", load_vector_cases("acvp_ml_kem_ek_check.json"))
def test_ml_kem_acvp_encapsulation_key_check(case: dict[str, object]) -> None:
    params = PARAMETERS[str(case["parameterSet"])]
    encapsulation_key = bytes.fromhex(str(case["ek"]))
    if case["testPassed"]:
        kem.validate_encapsulation_key(params, encapsulation_key)
    else:
        with pytest.raises(InvalidKeyError):
            kem.validate_encapsulation_key(params, encapsulation_key)
        with pytest.raises(InvalidKeyError):
            kem.ml_kem_encapsulate(params, encapsulation_key)


@pytest.mark.parametrize("name", PARAMETERS)
def test_ml_kem_interop_with_reference_implementation(name: str) -> None:
    params, reference = PARAMETERS[name], REFERENCE[name]
    # Reference creates the key and encapsulates; we decapsulate.
    reference_ek, reference_dk = reference.keygen()
    reference_secret, reference_ct = reference.encaps(reference_ek)
    assert kem.ml_kem_decapsulate(params, reference_dk, reference_ct) == reference_secret
    # We create the key and encapsulate; the reference decapsulates.
    ours = kem.generate_ml_kem_keypair(params)
    encapsulation = kem.ml_kem_encapsulate(params, ours.encapsulation_key)
    assert reference.decaps(ours.decapsulation_key, encapsulation.ciphertext) == (
        encapsulation.shared_secret
    )


@pytest.mark.parametrize("name", PARAMETERS)
def test_ml_kem_round_trip_and_sizes(name: str) -> None:
    params = PARAMETERS[name]
    keypair = kem.generate_ml_kem_keypair(params)
    assert len(keypair.encapsulation_key) == params.encapsulation_key_size
    assert len(keypair.decapsulation_key) == params.decapsulation_key_size
    encapsulation = kem.ml_kem_encapsulate(params, keypair.encapsulation_key)
    assert len(encapsulation.ciphertext) == params.ciphertext_size
    assert len(encapsulation.shared_secret) == 32
    assert (
        kem.ml_kem_decapsulate(params, keypair.decapsulation_key, encapsulation.ciphertext)
        == encapsulation.shared_secret
    )


@pytest.mark.parametrize("name", PARAMETERS)
def test_ml_kem_tampered_ciphertext_gives_different_key_without_error(name: str) -> None:
    params = PARAMETERS[name]
    keypair = kem.generate_ml_kem_keypair(params)
    encapsulation = kem.ml_kem_encapsulate(params, keypair.encapsulation_key)
    tampered = bytearray(encapsulation.ciphertext)
    tampered[0] ^= 1
    recovered = kem.ml_kem_decapsulate(params, keypair.decapsulation_key, bytes(tampered))
    assert recovered != encapsulation.shared_secret


def test_ml_kem_rejects_wrong_sizes() -> None:
    keypair = kem.generate_ml_kem_keypair(kem.ML_KEM_768)
    with pytest.raises(InvalidKeyError):
        kem.ml_kem_encapsulate(kem.ML_KEM_1024, keypair.encapsulation_key)
    with pytest.raises(InvalidKeyError):
        kem.ml_kem_decapsulate(kem.ML_KEM_768, keypair.decapsulation_key, b"short")
    with pytest.raises(InvalidKeyError):
        kem.generate_ml_kem_keypair_from_seed(kem.ML_KEM_768, bytes(10))


def test_encapsulation_key_with_out_of_range_coefficient_rejected() -> None:
    keypair = kem.generate_ml_kem_keypair(kem.ML_KEM_768)
    malformed = b"\xff\xff\xff" + keypair.encapsulation_key[3:]  # coefficients 4095 >= q
    with pytest.raises(InvalidKeyError):
        kem.validate_encapsulation_key(kem.ML_KEM_768, malformed)
