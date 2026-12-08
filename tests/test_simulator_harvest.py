"""Tests for recording conversations and running Shor on single messages."""

import pytest

from pqsignal.keys import generate_identity
from simulator.harvest import break_message, impostor_from_oracle, record_conversation
from simulator.oracle import recording_classical_keys

SCRIPT = [("alice", "hello bob"), ("bob", "the code is 4242"), ("alice", "thanks")]


def test_classical_recording_is_fully_readable() -> None:
    recording = record_conversation(SCRIPT, pq_enabled=False)
    plaintexts = [break_message(recording, index).plaintext for index in range(len(SCRIPT))]
    assert plaintexts == [text for _, text in SCRIPT]


def test_pq_recording_is_unreadable_including_automatic_messages() -> None:
    recording = record_conversation(SCRIPT, pq_enabled=True)
    assert any(message.automatic for message in recording.messages)
    for index in range(len(recording.messages)):
        result = break_message(recording, index)
        assert not result.readable and result.plaintext is None


@pytest.mark.parametrize("script", [[], [("bob", "hi")], [("alice", "hi"), ("carol", "hey")]])
def test_invalid_scripts_rejected(script: list[tuple[str, str]]) -> None:
    with pytest.raises(ValueError):
        record_conversation(script, pq_enabled=True)


def test_impostor_has_the_victims_public_identity() -> None:
    with recording_classical_keys() as oracle:
        victim = generate_identity("dave")
    impostor = impostor_from_oracle(victim.public, oracle)
    assert impostor.public == victim.public
    assert impostor.kem.decapsulation_key != victim.kem.decapsulation_key
