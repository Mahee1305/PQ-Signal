"""Shared helpers for the test suite."""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pqsignal.keys import (
    IdentityKeyPair,
    PrekeyBundle,
    PrekeyStore,
    current_last_resort_prekey,
    current_signed_prekey,
    generate_identity,
    new_prekey_store,
)

VECTOR_DIRECTORY = Path(__file__).parent / "vectors"


def load_vector_cases(file_name: str) -> Any:
    """Return the "cases" entry of an official test-vector file in tests/vectors."""
    with (VECTOR_DIRECTORY / file_name).open() as vector_file:
        return json.load(vector_file)["cases"]


# ---------------------------------------------------------------------------
# Protocol helpers
# ---------------------------------------------------------------------------

START_TIME = 1_700_000_000.0


@dataclass
class TestUser:
    """A user's identity and private prekey store, for tests."""

    __test__ = False  # not a pytest test class

    identity: IdentityKeyPair
    prekeys: PrekeyStore


def make_user(user_id: str, one_time_count: int = 2, pq_one_time_count: int = 2) -> TestUser:
    """Create a user with a small number of one-time prekeys."""
    identity = generate_identity(user_id)
    return TestUser(
        identity=identity,
        prekeys=new_prekey_store(identity, START_TIME, one_time_count, pq_one_time_count),
    )


def take_bundle(
    user: TestUser, use_one_time: bool = True, use_pq_one_time: bool = True
) -> PrekeyBundle:
    """Build the bundle the server would hand out, taking the lowest unused one-time keys.

    Like the server, it hands out the last-resort PQ prekey when no PQ
    one-time prekey is requested or left.
    """
    store = user.prekeys
    one_time = (
        store.one_time_prekeys[min(store.one_time_prekeys)].public
        if use_one_time and store.one_time_prekeys
        else None
    )
    pq_prekey = (
        store.pq_one_time_prekeys[min(store.pq_one_time_prekeys)].public
        if use_pq_one_time and store.pq_one_time_prekeys
        else current_last_resort_prekey(store).public
    )
    return PrekeyBundle(
        identity=user.identity.public,
        signed_prekey=current_signed_prekey(store).public,
        one_time_prekey=one_time,
        pq_prekey=pq_prekey,
    )
