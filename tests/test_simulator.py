"""Tests for the quantum-attacker simulator: one test per attack and setting, plus the oracle."""

import ast
from pathlib import Path

import pytest

from pqsignal.errors import InvalidKeyError
from pqsignal.primitives import dh, sig
from simulator.attacks import ATTACKS, Outcome
from simulator.oracle import recording_classical_keys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
REAL_CODE_PACKAGES = ("pqsignal", "server", "client")

EXPECTED = {
    # attack: (outcome without PQ, outcome with PQ)
    "hndl": (Outcome.SUCCEEDED, Outcome.BLOCKED),
    "impersonate-bob": (Outcome.SUCCEEDED, Outcome.BLOCKED),
    "impersonate-alice": (Outcome.SUCCEEDED, Outcome.CONTAINED),
    "state-theft": (Outcome.SUCCEEDED, Outcome.CONTAINED),
    "replay": (Outcome.SUCCEEDED, Outcome.BLOCKED),
    "downgrade": (Outcome.SUCCEEDED, Outcome.BLOCKED),
}


@pytest.mark.parametrize("mode", sorted(EXPECTED))
def test_attack_succeeds_without_pq(mode: str) -> None:
    assert ATTACKS[mode](False).outcome is EXPECTED[mode][0]


@pytest.mark.parametrize("mode", sorted(EXPECTED))
def test_attack_outcome_with_pq(mode: str) -> None:
    assert ATTACKS[mode](True).outcome is EXPECTED[mode][1]


def test_hndl_with_pq_reads_nothing() -> None:
    assert ATTACKS["hndl"](True).summary.startswith("decrypted 0 of")


def test_state_theft_with_pq_heals() -> None:
    result = ATTACKS["state-theft"](True)
    assert "locked out for good" in result.summary


def test_impersonate_alice_with_pq_is_flagged_and_times_out() -> None:
    details = " ".join(ATTACKS["impersonate-alice"](True).details)
    assert "[UNVERIFIED]" in details
    assert "cannot read Bob's reply" in details
    assert "timed_out" in details


def test_oracle_recovers_only_keys_created_while_recording() -> None:
    before = dh.generate_x25519_keypair()
    with recording_classical_keys() as oracle:
        during = dh.generate_x25519_keypair()
        signing = sig.generate_ed25519_keypair()
    after = dh.generate_x25519_keypair()
    assert oracle.recover_x25519_keypair(during.public_key) == during
    assert oracle.recover_ed25519_keypair(signing.public_key) == signing
    for unseen in (before, after):
        with pytest.raises(InvalidKeyError):
            oracle.recover_x25519_keypair(unseen.public_key)


def test_oracle_restores_the_real_functions_even_after_an_error() -> None:
    original = dh.generate_x25519_keypair
    with pytest.raises(RuntimeError), recording_classical_keys():
        raise RuntimeError("simulated failure")
    assert dh.generate_x25519_keypair is original


def test_real_code_never_imports_simulator() -> None:
    for package in REAL_CODE_PACKAGES:
        for source in (PROJECT_ROOT / package).rglob("*.py"):
            tree = ast.parse(source.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                else:
                    continue
                assert not any(name.split(".")[0] == "simulator" for name in names), source
