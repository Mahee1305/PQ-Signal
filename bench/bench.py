"""Sizes and timings of PQ-Signal, next to the classical (PQ-off) protocol.

    python -m bench.bench [--iterations N]

Prints two markdown tables: sizes in bytes, and median running times in
milliseconds. Every size is measured from real encoded messages.
"""

import argparse
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass

from pqsignal.constants import (
    CONTENT_TYPE_TEXT,
    ED25519_PUBLIC_KEY_SIZE,
    ED25519_SIGNATURE_SIZE,
    ML_DSA_87_PUBLIC_KEY_SIZE,
    ML_DSA_87_SIGNATURE_SIZE,
    ML_KEM_1024_ENCAPSULATION_KEY_SIZE,
    X25519_KEY_SIZE,
)
from pqsignal.encoding import decode_fields
from pqsignal.handshake import accept_handshake_as_bob, start_handshake_as_alice
from pqsignal.keys import (
    IdentityKeyPair,
    PrekeyBundle,
    PrekeyStore,
    current_signed_prekey,
    generate_identity,
    new_prekey_store,
)
from pqsignal.messages import (
    serialize_header,
    serialize_identity,
    serialize_one_time_prekey,
    serialize_pq_prekey,
    serialize_signed_prekey,
)
from pqsignal.primitives import dh, kem, sig
from pqsignal.ratchet import (
    RatchetState,
    decrypt_message,
    encrypt_message,
    init_ratchet_as_alice,
    init_ratchet_as_bob,
)
from pqsignal.session import SessionStore, encrypt_for_peer, start_session_as_alice
from simulator import classical_variant as cv

DEFAULT_ITERATIONS = 20
BENCH_START = 1_700_000_000.0
MILLISECONDS = 1000.0
SAMPLE_TEXT = b"benchmark message"
HYBRID_SIGNATURE_SIZE = ED25519_SIGNATURE_SIZE + ML_DSA_87_SIGNATURE_SIZE

# Raw key and signature bytes in a bundle with one PQ prekey (no IDs, no encoding).
RAW_BUNDLE_BYTES = (
    X25519_KEY_SIZE  # IK
    + ED25519_PUBLIC_KEY_SIZE
    + ML_DSA_87_PUBLIC_KEY_SIZE  # IKS (both halves)
    + ML_KEM_1024_ENCAPSULATION_KEY_SIZE  # IKK
    + X25519_KEY_SIZE
    + HYBRID_SIGNATURE_SIZE  # SPK with its hybrid signature
    + X25519_KEY_SIZE  # OPK
    + ML_KEM_1024_ENCAPSULATION_KEY_SIZE
    + HYBRID_SIGNATURE_SIZE  # PQ prekey with its hybrid signature
)


@dataclass(frozen=True)
class Row:
    """One line of a results table. `classical` is None where there is no counterpart."""

    item: str
    classical: float | None
    post_quantum: float


def median_milliseconds(operation: Callable[[], object], iterations: int) -> float:
    """Run `operation` repeatedly and return the median time in milliseconds."""
    samples = []
    for _ in range(iterations):
        start = time.perf_counter()
        operation()
        samples.append((time.perf_counter() - start) * MILLISECONDS)
    return statistics.median(samples)


# ---------------------------------------------------------------------------
# Setting up both protocols
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PqSetup:
    """Bob's keys and bundle, and Alice's identity, for PQ-Signal."""

    alice: IdentityKeyPair
    bob: IdentityKeyPair
    bob_prekeys: PrekeyStore
    bundle: PrekeyBundle


def make_pq_setup() -> PqSetup:
    """Users with one prekey of each kind, and the full bundle the server would hand out."""
    alice, bob = generate_identity("alice"), generate_identity("bob")
    prekeys = new_prekey_store(bob, BENCH_START, 1, 1)
    bundle = PrekeyBundle(
        identity=bob.public,
        signed_prekey=current_signed_prekey(prekeys).public,
        one_time_prekey=next(iter(prekeys.one_time_prekeys.values())).public,
        pq_prekey=next(iter(prekeys.pq_one_time_prekeys.values())).public,
    )
    return PqSetup(alice, bob, prekeys, bundle)


def make_pq_ratchets(setup: PqSetup) -> tuple[RatchetState, RatchetState]:
    """(Alice's, Bob's) ratchet states after Bob decrypted Alice's first message."""
    alice_side = start_handshake_as_alice(setup.alice, setup.bundle)
    bob_side = accept_handshake_as_bob(setup.bob, setup.bob_prekeys, alice_side.prefix)
    alice_state = init_ratchet_as_alice(
        alice_side.session_key,
        alice_side.transcript_hash,
        alice_side.bob_signed_prekey_public,
        setup.alice.kem,
    )
    bob_state = init_ratchet_as_bob(
        bob_side.session_key,
        bob_side.transcript_hash,
        bob_side.signed_prekey,
        setup.alice.kem.encapsulation_key,
    )
    bob_state = decrypt_message(bob_state, encrypt_message(alice_state, SAMPLE_TEXT)).state
    return alice_state, bob_state


@dataclass(frozen=True)
class ClassicalSetup:
    """Bob's keys and bundle, and Alice's identity, for the classical protocol."""

    alice: cv.ClassicalIdentity
    bob: cv.ClassicalIdentity
    bob_prekeys: cv.ClassicalPrekeyStore
    bundle: cv.ClassicalBundle
    encoded_bundle_size: int


def make_classical_setup() -> ClassicalSetup:
    """Classical users with one one-time prekey, and the bundle size as served."""
    alice, bob = cv.generate_classical_identity("alice"), cv.generate_classical_identity("bob")
    prekeys, spk_id, spk_public, spk_signature, one_time = cv.generate_classical_prekeys(bob, 1, 1)
    opk_id, opk_public = one_time[0]
    bundle = cv.ClassicalBundle(bob.public, spk_id, spk_public, spk_signature, opk_id, opk_public)
    size = (
        len(cv.serialize_classical_identity(bob.public))
        + len(cv.serialize_classical_signed_prekey(spk_id, spk_public, spk_signature))
        + len(cv.serialize_classical_one_time_prekey(opk_id, opk_public))
    )
    return ClassicalSetup(alice, bob, prekeys, bundle, size)


def make_classical_ratchets(
    setup: ClassicalSetup,
) -> tuple[cv.ClassicalRatchetState, cv.ClassicalRatchetState]:
    """(Alice's, Bob's) classical states after Bob decrypted Alice's first message."""
    result = cv.start_classical_handshake(setup.alice, setup.bundle)
    alice_state = cv.init_classical_ratchet_as_alice(result)
    bob_result, signed = cv.accept_classical_handshake(setup.bob, setup.bob_prekeys, result.prefix)
    bob_state, _ = cv.classical_decrypt(
        cv.init_classical_ratchet_as_bob(bob_result, signed),
        cv.classical_encrypt(alice_state, SAMPLE_TEXT),
    )
    return alice_state, bob_state


def classical_header_size(ratchet_message: bytes) -> int:
    """The header part of an encoded classical ratchet message."""
    header, _ = decode_fields(ratchet_message, 2)
    return len(header)


# ---------------------------------------------------------------------------
# Measurements
# ---------------------------------------------------------------------------


def measure_sizes() -> list[Row]:
    """Bundle, first-message and header sizes for both protocols."""
    pq = make_pq_setup()
    classical = make_classical_setup()
    if pq.bundle.one_time_prekey is None or pq.bundle.pq_prekey is None:
        raise ValueError("the benchmark bundle must be complete")
    encoded_bundle = (
        len(serialize_identity(pq.bundle.identity))
        + len(serialize_signed_prekey(pq.bundle.signed_prekey))
        + len(serialize_one_time_prekey(pq.bundle.one_time_prekey))
        + len(serialize_pq_prekey(pq.bundle.pq_prekey))
    )

    sessions = SessionStore()
    start_session_as_alice(sessions, pq.alice, pq.bundle, BENCH_START)
    pq_first_message = encrypt_for_peer(sessions, "bob", CONTENT_TYPE_TEXT, SAMPLE_TEXT)

    alice_state, bob_state = make_pq_ratchets(make_pq_setup())
    alice_first_chain = encrypt_message(alice_state, SAMPLE_TEXT).header
    bob_first_chain_message = encrypt_message(bob_state, SAMPLE_TEXT)
    alice_state = decrypt_message(alice_state, bob_first_chain_message).state
    later_chain = encrypt_message(alice_state, SAMPLE_TEXT).header

    classical_result = cv.start_classical_handshake(classical.alice, classical.bundle)
    classical_message = cv.classical_encrypt(
        cv.init_classical_ratchet_as_alice(classical_result), SAMPLE_TEXT
    )
    classical_first = cv.build_classical_initial_message(classical_result.prefix, classical_message)
    header = float(classical_header_size(classical_message))

    return [
        Row("prekey bundle: raw key and signature bytes", None, RAW_BUNDLE_BYTES),
        Row("prekey bundle: encoded, as served", classical.encoded_bundle_size, encoded_bundle),
        Row(
            "first message (prefix, header, ciphertext)",
            len(classical_first),
            len(pq_first_message),
        ),
        Row("header on Alice's first chain", header, len(serialize_header(alice_first_chain))),
        Row(
            "header on Bob's first chain (with CT3)",
            header,
            len(serialize_header(bob_first_chain_message.header)),
        ),
        Row("header on every later chain", header, len(serialize_header(later_chain))),
    ]


def measure_primitive_timings(iterations: int) -> list[tuple[str, float]]:
    """Median times of each primitive operation."""
    x25519_a, x25519_b = dh.generate_x25519_keypair(), dh.generate_x25519_keypair()
    ed25519 = sig.generate_ed25519_keypair()
    ed25519_signature = sig.ed25519_sign(ed25519.private_key, SAMPLE_TEXT)
    ml_dsa = sig.generate_ml_dsa_87_keypair()
    ml_dsa_signature = sig.ml_dsa_87_sign(ml_dsa.private_key, SAMPLE_TEXT)
    kem_768 = kem.generate_ml_kem_keypair(kem.ML_KEM_768)
    kem_1024 = kem.generate_ml_kem_keypair(kem.ML_KEM_1024)
    ct_768 = kem.ml_kem_encapsulate(kem.ML_KEM_768, kem_768.encapsulation_key).ciphertext
    ct_1024 = kem.ml_kem_encapsulate(kem.ML_KEM_1024, kem_1024.encapsulation_key).ciphertext

    def time_it(operation: Callable[[], object]) -> float:
        return median_milliseconds(operation, iterations)

    return [
        ("X25519 key generation", time_it(dh.generate_x25519_keypair)),
        (
            "X25519 shared secret",
            time_it(lambda: dh.x25519_shared_secret(x25519_a.private_key, x25519_b.public_key)),
        ),
        ("Ed25519 sign", time_it(lambda: sig.ed25519_sign(ed25519.private_key, SAMPLE_TEXT))),
        (
            "Ed25519 verify",
            time_it(lambda: sig.ed25519_verify(ed25519.public_key, SAMPLE_TEXT, ed25519_signature)),
        ),
        ("ML-KEM-768 key generation", time_it(lambda: kem.generate_ml_kem_keypair(kem.ML_KEM_768))),
        (
            "ML-KEM-768 encapsulate",
            time_it(lambda: kem.ml_kem_encapsulate(kem.ML_KEM_768, kem_768.encapsulation_key)),
        ),
        (
            "ML-KEM-768 decapsulate",
            time_it(
                lambda: kem.ml_kem_decapsulate(kem.ML_KEM_768, kem_768.decapsulation_key, ct_768)
            ),
        ),
        (
            "ML-KEM-1024 key generation",
            time_it(lambda: kem.generate_ml_kem_keypair(kem.ML_KEM_1024)),
        ),
        (
            "ML-KEM-1024 encapsulate",
            time_it(lambda: kem.ml_kem_encapsulate(kem.ML_KEM_1024, kem_1024.encapsulation_key)),
        ),
        (
            "ML-KEM-1024 decapsulate",
            time_it(
                lambda: kem.ml_kem_decapsulate(kem.ML_KEM_1024, kem_1024.decapsulation_key, ct_1024)
            ),
        ),
        ("ML-DSA-87 key generation", time_it(sig.generate_ml_dsa_87_keypair)),
        ("ML-DSA-87 sign", time_it(lambda: sig.ml_dsa_87_sign(ml_dsa.private_key, SAMPLE_TEXT))),
        (
            "ML-DSA-87 verify",
            time_it(lambda: sig.ml_dsa_87_verify(ml_dsa.public_key, SAMPLE_TEXT, ml_dsa_signature)),
        ),
    ]


def measure_protocol_timings(iterations: int) -> list[Row]:
    """Median times of the handshake and ratchet operations, classical next to PQ."""
    pq = make_pq_setup()
    classical = make_classical_setup()
    pq_prefix = start_handshake_as_alice(pq.alice, pq.bundle).prefix
    classical_prefix = cv.start_classical_handshake(classical.alice, classical.bundle).prefix

    # A message on an existing chain, and one that starts a new chain.
    pq_alice, pq_bob = make_pq_ratchets(pq)
    pq_same_chain = encrypt_message(pq_alice, SAMPLE_TEXT)
    pq_alice = decrypt_message(pq_alice, encrypt_message(pq_bob, SAMPLE_TEXT)).state
    pq_new_chain = encrypt_message(pq_alice, SAMPLE_TEXT)
    c_alice, c_bob = make_classical_ratchets(classical)
    c_same_chain = cv.classical_encrypt(c_alice, SAMPLE_TEXT)
    c_alice, _ = cv.classical_decrypt(c_alice, cv.classical_encrypt(c_bob, SAMPLE_TEXT))
    c_new_chain = cv.classical_encrypt(c_alice, SAMPLE_TEXT)

    def time_it(operation: Callable[[], object]) -> float:
        return median_milliseconds(operation, iterations)

    return [
        Row(
            "handshake: Alice (verify bundle, derive SK)",
            time_it(lambda: cv.start_classical_handshake(classical.alice, classical.bundle)),
            time_it(lambda: start_handshake_as_alice(pq.alice, pq.bundle)),
        ),
        Row(
            "handshake: Bob (derive SK)",
            time_it(
                lambda: cv.accept_classical_handshake(
                    classical.bob, classical.bob_prekeys, classical_prefix
                )
            ),
            time_it(lambda: accept_handshake_as_bob(pq.bob, pq.bob_prekeys, pq_prefix)),
        ),
        Row(
            "encrypt a message",
            time_it(lambda: cv.classical_encrypt(c_alice, SAMPLE_TEXT)),
            time_it(lambda: encrypt_message(pq_alice, SAMPLE_TEXT)),
        ),
        Row(
            "decrypt a message on an existing chain",
            time_it(lambda: cv.classical_decrypt(c_bob, c_same_chain)),
            time_it(lambda: decrypt_message(pq_bob, pq_same_chain)),
        ),
        Row(
            "decrypt a message that starts a new chain",
            time_it(lambda: cv.classical_decrypt(c_bob, c_new_chain)),
            time_it(lambda: decrypt_message(pq_bob, pq_new_chain)),
        ),
    ]


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def format_value(value: float | None, as_integer: bool) -> str:
    """Format one table cell ('-' where there is nothing to compare)."""
    if value is None:
        return "-"
    return f"{int(value):,}" if as_integer else f"{value:.3f}"


def print_table(title: str, rows: list[Row], unit: str, as_integer: bool) -> None:
    """Print rows as a markdown table."""
    print(f"\n### {title}\n")
    print(f"| | classical ({unit}) | PQ-Signal ({unit}) |")
    print("|---|---:|---:|")
    for row in rows:
        print(
            f"| {row.item} | {format_value(row.classical, as_integer)} "
            f"| {format_value(row.post_quantum, as_integer)} |"
        )


def print_primitive_table(rows: list[tuple[str, float]]) -> None:
    """Print the primitive timings as a two-column markdown table."""
    print("\n### Primitive timings (median)\n")
    print("| operation | time (ms) |")
    print("|---|---:|")
    for name, milliseconds in rows:
        print(f"| {name} | {milliseconds:.3f} |")


def main() -> None:
    """Measure everything and print the tables."""
    parser = argparse.ArgumentParser(description="PQ-Signal benchmarks")
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    iterations = parser.parse_args().iterations
    print_table("Sizes", measure_sizes(), "bytes", as_integer=True)
    print_primitive_table(measure_primitive_timings(iterations))
    print_table("Protocol timings (median)", measure_protocol_timings(iterations), "ms", False)


if __name__ == "__main__":
    main()
