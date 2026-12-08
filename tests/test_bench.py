"""Tests for the benchmarks: the reported sizes are exact, and the timing code runs."""

from bench.bench import (
    RAW_BUNDLE_BYTES,
    measure_primitive_timings,
    measure_protocol_timings,
    measure_sizes,
)
from pqsignal.constants import LENGTH_PREFIX_SIZE, UINT32_SIZE

# Fields per blob: identity 5, signed prekey 4, one-time prekey 2, PQ prekey 5.
BUNDLE_FIELD_COUNT = 5 + 4 + 2 + 5
# Non-key bytes: the user ID "bob", three 4-byte key IDs and the 1-byte PQ kind.
BUNDLE_EXTRA_BYTES = len("bob") + 3 * UINT32_SIZE + 1


def test_raw_bundle_size_is_15238_bytes() -> None:
    assert RAW_BUNDLE_BYTES == 15_238


def test_bundle_encoded_size() -> None:
    sizes = {row.item: row.post_quantum for row in measure_sizes()}
    expected = RAW_BUNDLE_BYTES + BUNDLE_EXTRA_BYTES + BUNDLE_FIELD_COUNT * LENGTH_PREFIX_SIZE
    assert sizes["prekey bundle: encoded, as served"] == expected


def test_header_sizes_are_ordered_as_expected() -> None:
    sizes = {row.item: row.post_quantum for row in measure_sizes()}
    first = sizes["header on Alice's first chain"]
    later = sizes["header on every later chain"]
    bob_first = sizes["header on Bob's first chain (with CT3)"]
    # Later chains add an ML-KEM-768 ciphertext; Bob's first chain also adds CT3.
    assert later - first == 1088
    assert bob_first - later == 1568


def test_timings_run() -> None:
    assert all(value >= 0 for _, value in measure_primitive_timings(iterations=1))
    assert all(row.post_quantum >= 0 for row in measure_protocol_timings(iterations=1))
