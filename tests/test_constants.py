"""Sanity checks on the protocol constants."""

from pqsignal import constants


def test_labels_are_unique() -> None:
    assert len(set(constants.ALL_LABELS)) == len(constants.ALL_LABELS)


def test_every_label_constant_is_listed() -> None:
    label_values = {
        value
        for name, value in vars(constants).items()
        if name.startswith("LABEL_") and isinstance(value, bytes)
    }
    assert label_values == set(constants.ALL_LABELS)


def test_labels_are_versioned() -> None:
    for label in constants.ALL_LABELS:
        assert label.startswith((b"PQSignal-v1 ", b"PQSignal-classical "))


def test_ml_kem_sizes_match_fips_203_formulas() -> None:
    # Encapsulation key: k polynomials of 384 bytes plus a 32-byte seed.
    for rank, size in (
        (constants.ML_KEM_768_RANK, constants.ML_KEM_768_ENCAPSULATION_KEY_SIZE),
        (constants.ML_KEM_1024_RANK, constants.ML_KEM_1024_ENCAPSULATION_KEY_SIZE),
    ):
        assert size == rank * constants.ML_KEM_ENCODED_POLYNOMIAL_SIZE + 32
    # Ciphertext: 32 * (du * k + dv) with (du, dv) = (10, 4) and (11, 5).
    assert constants.ML_KEM_768_CIPHERTEXT_SIZE == 32 * (10 * 3 + 4)
    assert constants.ML_KEM_1024_CIPHERTEXT_SIZE == 32 * (11 * 4 + 5)


def test_ml_dsa_87_sizes_match_fips_204() -> None:
    # Public key: 32-byte seed plus k = 8 polynomials of 320 bytes.
    assert constants.ML_DSA_87_PUBLIC_KEY_SIZE == 32 + 8 * 320
    assert constants.ML_DSA_87_SIGNATURE_SIZE == 4627


def test_type_bytes_are_distinct() -> None:
    key_types = {
        constants.KEY_TYPE_SIGNED_PREKEY,
        constants.KEY_TYPE_PQ_LAST_RESORT_PREKEY,
        constants.KEY_TYPE_PQ_ONE_TIME_PREKEY,
    }
    assert len(key_types) == 3
    message_kinds = {constants.MESSAGE_KIND_INITIAL, constants.MESSAGE_KIND_NORMAL}
    content_types = {constants.CONTENT_TYPE_TEXT, constants.CONTENT_TYPE_CONTROL}
    versions = {constants.PROTOCOL_VERSION, constants.CLASSICAL_PROTOCOL_VERSION}
    assert len(message_kinds) == len(content_types) == len(versions) == 2


def test_handshake_constants() -> None:
    assert constants.HANDSHAKE_F_PREFIX == b"\xff" * 32
    assert constants.HANDSHAKE_SALT == bytes(64)
