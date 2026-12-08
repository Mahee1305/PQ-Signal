"""Tests for the client: state files, the messenger flow against a real server app, the CLI."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from client import cli
from client.messenger import (
    Account,
    check_inbox,
    create_account,
    ensure_session,
    maintain,
    process_incoming,
    refill_prekeys,
    rotate_prekeys_if_due,
    send_text,
)
from client.net import IncomingPayload, ServerClient
from client.storage import StateFileError, load_state, save_state
from pqsignal.constants import (
    CONFIRMATION_TIMEOUT_SECONDS,
    ONE_TIME_PREKEY_BATCH,
    SIGNED_PREKEY_ROTATION_SECONDS,
)
from pqsignal.errors import IdentityChangedError
from pqsignal.session import SessionStatus, select_active_session
from server.app import create_app
from tests.helpers import START_TIME

FEW_PREKEYS = 3


@pytest.fixture
def http(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(str(tmp_path / "server.db"))) as client:
        yield client


def new_user(http: TestClient, user_id: str) -> tuple[Account, ServerClient]:
    server = ServerClient("http://testserver", http_client=http)
    account = create_account(user_id, server, START_TIME, FEW_PREKEYS, FEW_PREKEYS)
    return account, server


def exchange_until_confirmed(
    alice: Account, alice_server: ServerClient, bob: Account, bob_server: ServerClient
) -> None:
    alice_server.send_message("bob", send_text(alice, alice_server, "bob", "hi bob", START_TIME))
    check_inbox(bob, bob_server, START_TIME)  # sends Bob's automatic reply (CT3)
    check_inbox(alice, alice_server, START_TIME)  # sends Alice's automatic confirmation
    check_inbox(bob, bob_server, START_TIME)  # Bob verifies the tag


def test_full_flow_over_the_server(http: TestClient) -> None:
    alice, alice_server = new_user(http, "alice")
    bob, bob_server = new_user(http, "bob")
    alice_server.send_message("bob", send_text(alice, alice_server, "bob", "first", START_TIME))
    alice_server.send_message("bob", send_text(alice, alice_server, "bob", "second", START_TIME))

    events = check_inbox(bob, bob_server, START_TIME)
    assert [e.message.body for e in events if e.message] == [b"first", b"second"]
    assert all(e.message and not e.message.verified for e in events)
    assert events[0].new_session and events[0].automatic_reply is not None

    check_inbox(alice, alice_server, START_TIME)
    check_inbox(bob, bob_server, START_TIME)
    session = select_active_session(bob.sessions, "alice")
    assert session.status is SessionStatus.CONFIRMED
    assert all(message.verified for message in session.received_messages)

    bob_server.send_message("alice", send_text(bob, bob_server, "alice", "hello alice", START_TIME))
    reply = check_inbox(alice, alice_server, START_TIME)
    assert reply[0].message is not None and reply[0].message.verified


def test_state_file_round_trip_keeps_the_conversation_working(
    http: TestClient, tmp_path: Path
) -> None:
    alice, alice_server = new_user(http, "alice")
    bob, bob_server = new_user(http, "bob")
    exchange_until_confirmed(alice, alice_server, bob, bob_server)

    save_state(alice, tmp_path / "alice.json")
    save_state(bob, tmp_path / "bob.json")
    alice = load_state(tmp_path / "alice.json", Account)
    bob = load_state(tmp_path / "bob.json", Account)
    assert select_active_session(bob.sessions, "alice").status is SessionStatus.CONFIRMED

    alice_server.send_message(
        "bob", send_text(alice, alice_server, "bob", "after reload", START_TIME)
    )
    events = check_inbox(bob, bob_server, START_TIME)
    assert events[0].message is not None and events[0].message.body == b"after reload"
    assert events[0].message.verified


def test_state_file_is_private_and_contains_no_raw_bytes(http: TestClient, tmp_path: Path) -> None:
    alice, _ = new_user(http, "alice")
    path = tmp_path / "alice.json"
    save_state(alice, path)
    assert path.stat().st_mode & 0o777 == 0o600
    assert alice.identity.dh.private_key not in path.read_bytes()  # stored as base64 text


def test_corrupted_state_file_rejected(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text('{"format_version": 1, "state": {"user_id": 5}}')
    with pytest.raises(StateFileError):
        load_state(path, Account)
    path.write_text("not json")
    with pytest.raises(StateFileError):
        load_state(path, Account)


def test_bad_message_is_reported_not_raised(http: TestClient) -> None:
    bob, _ = new_user(http, "bob")
    event = process_incoming(bob, IncomingPayload(1, "alice", b"garbage"), START_TIME)
    assert event.error is not None and event.message is None


def test_identity_change_is_detected(http: TestClient, tmp_path: Path) -> None:
    alice, alice_server = new_user(http, "alice")
    new_user(http, "bob")
    ensure_session(alice, alice_server, "bob", START_TIME)
    # Bob's identity keys change (for example, the server swapped them).
    impostor_bundle_owner, _ = new_user(http, "mallory")
    alice.known_identities["bob"] = impostor_bundle_owner.identity.public
    alice.sessions.active_session_ids.clear()
    with pytest.raises(IdentityChangedError):
        ensure_session(alice, alice_server, "bob", START_TIME)
    ensure_session(alice, alice_server, "bob", START_TIME, accept_new_identity=True)


def test_prekeys_are_refilled_when_low(http: TestClient) -> None:
    bob, bob_server = new_user(http, "bob")
    uploaded = refill_prekeys(bob, bob_server, START_TIME)
    assert uploaded == 2 * ONE_TIME_PREKEY_BATCH
    assert bob_server.count_prekeys() == (
        FEW_PREKEYS + ONE_TIME_PREKEY_BATCH,
        FEW_PREKEYS + ONE_TIME_PREKEY_BATCH,
    )
    assert refill_prekeys(bob, bob_server, START_TIME) == 0


def test_rotation_is_published(http: TestClient) -> None:
    _, alice_server = new_user(http, "alice")
    bob, bob_server = new_user(http, "bob")
    later = START_TIME + SIGNED_PREKEY_ROTATION_SECONDS
    assert rotate_prekeys_if_due(bob, bob_server, later)
    raw = alice_server.fetch_bundle("bob")
    assert bob.prekeys.current_signed_prekey_id.to_bytes(4, "big") in raw.signed_prekey


def test_maintain_times_out_unconfirmed_sessions(http: TestClient) -> None:
    alice, alice_server = new_user(http, "alice")
    bob, bob_server = new_user(http, "bob")
    alice_server.send_message("bob", send_text(alice, alice_server, "bob", "hi", START_TIME))
    check_inbox(bob, bob_server, START_TIME)
    maintain(bob, bob_server, START_TIME + CONFIRMATION_TIMEOUT_SECONDS)
    assert select_active_session(bob.sessions, "alice").status is SessionStatus.TIMED_OUT


def test_cli_formats_badges_and_warnings() -> None:
    assert cli.describe_badge(True) == "[verified]"
    assert cli.describe_badge(False) == "[UNVERIFIED]"
    assert "impersonation" in cli.describe_status(SessionStatus.TIMED_OUT)


def test_cli_rejects_unknown_user(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = cli.main(["--user", "nobody", "--state-dir", str(tmp_path), "status"])
    assert exit_code == 1
    assert "cannot read state file" in capsys.readouterr().err
