"""Checks that the environment provides exactly what the protocol needs."""

from pqsignal.constants import ML_DSA_87_NAME, ML_KEM_768_NAME, ML_KEM_1024_NAME
from pqsignal.primitives.liboqs_loader import oqs


def test_liboqs_version_is_pinned() -> None:
    assert oqs.oqs_version() == "0.16.0"


def test_environment_has_required_algorithms() -> None:
    assert ML_KEM_768_NAME in oqs.get_enabled_kem_mechanisms()
    assert ML_KEM_1024_NAME in oqs.get_enabled_kem_mechanisms()
    assert ML_DSA_87_NAME in oqs.get_enabled_sig_mechanisms()
