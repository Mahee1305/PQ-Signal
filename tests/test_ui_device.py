"""Tests for the device: login, chatting, confirmation, the drawer, and no leaked secrets."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from server.app import create_app as create_server
from tests.ui_helpers import PASSWORD, all_secrets, assert_no_secret_in, make_device
from ui.device_app import create_app as create_device_app
from ui.device_core import Device


@pytest.fixture
def relay(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_server(str(tmp_path / "server.db"))) as client:
        yield client


class Phone:
    """A device and its website, logged in as one user."""

    def __init__(self, device: Device, username: str) -> None:
        self.device = device
        self.web = TestClient(create_device_app(device, background_polling=False))
        token = self.web.post("/api/register", json={"username": username, "password": PASSWORD})
        assert token.status_code == 200
        self.headers = {"Authorization": f"Bearer {token.json()['token']}"}

    def send(self, peer: str, text: str) -> None:
        assert (
            self.web.post(
                f"/api/chats/{peer}", json={"text": text}, headers=self.headers
            ).status_code
            == 200
        )

    def chat(self, peer: str) -> dict[str, Any]:
        response = self.web.get(f"/api/chats/{peer}", headers=self.headers)
        assert response.status_code == 200
        return dict(response.json())


def phones(tmp_path: Path, relay: TestClient, *names: str) -> list[Phone]:
    return [Phone(make_device(tmp_path / name, relay), name) for name in names]


def test_full_conversation_with_retroactive_verification(tmp_path: Path, relay: TestClient) -> None:
    alice, bob = phones(tmp_path, relay, "alice", "bob")
    alice.send("bob", "Hi Bob")
    bob.device.poll()  # Bob receives the message and auto-replies with CT3
    first = bob.chat("alice")
    assert first["status"] == "unconfirmed"
    assert first["messages"] == [
        {"outgoing": False, "text": "Hi Bob", "at": first["messages"][0]["at"], "verified": False}
    ]
    alice.device.poll()  # Alice processes CT3 and auto-confirms
    bob.device.poll()  # Bob verifies the tag
    confirmed = bob.chat("alice")
    assert confirmed["status"] == "confirmed"
    assert all(message["verified"] for message in confirmed["messages"])
    assert confirmed["transcript"] == alice.chat("bob")["transcript"]


def test_drawer_shows_every_protocol_step(tmp_path: Path, relay: TestClient) -> None:
    alice, bob = phones(tmp_path, relay, "alice", "bob")
    alice.send("bob", "Hi Bob")
    bob.device.poll()
    alice.device.poll()
    bob.device.poll()
    alice_titles = [event["title"] for event in alice.chat("bob")["events"]]
    bob_titles = [event["title"] for event in bob.chat("alice")["events"]]
    for title in (
        "Fetched bob's prekey bundle",
        "Post-quantum encapsulations (ML-KEM-1024)",
        "Received CT3 and recovered SS3",
        "Sent my confirmation tag",
        "Session CONFIRMED",
    ):
        assert title in alice_titles
    for title in ("New session from alice", "My first reply carries CT3", "Session CONFIRMED"):
        assert title in bob_titles

    # Both devices show the same confirmation-key fingerprint.
    def fingerprints(events: list[dict[str, Any]]) -> set[str]:
        return {
            line.split("K_conf = ")[1][:8]
            for event in events
            for line in event["lines"]
            if "K_conf = " in line
        }

    assert fingerprints(alice.chat("bob")["events"]) == fingerprints(bob.chat("alice")["events"])


def test_no_secret_ever_reaches_the_browser(tmp_path: Path, relay: TestClient) -> None:
    alice, bob = phones(tmp_path, relay, "alice", "bob")
    alice.send("bob", "Hi Bob")
    for _ in range(3):
        bob.device.poll()
        alice.device.poll()
    bob.send("alice", "Hello Alice")
    alice.device.poll()
    for phone, peer in ((alice, "bob"), (bob, "alice")):
        logged_in = phone.device._session  # the test inspects the device's own state
        assert logged_in is not None
        state = logged_in.state
        responses = [
            phone.web.get("/api/contacts", headers=phone.headers).text,
            phone.web.get(f"/api/chats/{peer}", headers=phone.headers).text,
            phone.web.get(f"/api/safety/{peer}", headers=phone.headers).text,
        ]
        assert_no_secret_in("".join(responses), all_secrets(state))


def test_unconfirmed_session_times_out_with_the_demo_clock(
    tmp_path: Path, relay: TestClient
) -> None:
    carol, bob = phones(tmp_path, relay, "carol", "bob")
    carol.send("bob", "Hi, it's Carol")
    bob.device.poll()  # Carol never comes back online to confirm
    bob.web.post("/api/demo/skip-day", headers=bob.headers)
    assert bob.chat("carol")["status"] == "timed_out"


def test_login_logout_and_wrong_password(tmp_path: Path, relay: TestClient) -> None:
    (alice,) = phones(tmp_path, relay, "alice")
    assert alice.web.post("/api/logout", headers=alice.headers).status_code == 200
    assert alice.web.get("/api/contacts", headers=alice.headers).status_code == 401
    wrong = alice.web.post("/api/login", json={"username": "alice", "password": "not the password"})
    assert wrong.status_code == 401
    right = alice.web.post("/api/login", json={"username": "alice", "password": PASSWORD})
    assert right.status_code == 200


def test_registration_rules(tmp_path: Path, relay: TestClient) -> None:
    web = TestClient(
        create_device_app(make_device(tmp_path / "x", relay), background_polling=False)
    )
    short = web.post("/api/register", json={"username": "erin", "password": "short"})
    assert short.status_code == 400
    assert (
        web.post("/api/register", json={"username": "erin", "password": PASSWORD}).status_code
        == 200
    )
    again = web.post("/api/register", json={"username": "erin", "password": PASSWORD})
    assert again.status_code == 400


def test_safety_number_needs_a_known_contact(tmp_path: Path, relay: TestClient) -> None:
    alice, bob = phones(tmp_path, relay, "alice", "bob")
    assert alice.web.get("/api/safety/bob", headers=alice.headers).status_code == 400
    alice.send("bob", "hi")
    bob.device.poll()
    safety_a = alice.web.get("/api/safety/bob", headers=alice.headers).json()
    safety_b = bob.web.get("/api/safety/alice", headers=bob.headers).json()
    assert safety_a["number"] == safety_b["number"]
    assert safety_a["qr"].startswith("data:image/svg+xml")


def test_saved_state_is_encrypted(tmp_path: Path, relay: TestClient) -> None:
    alice, bob = phones(tmp_path, relay, "alice", "bob")
    alice.send("bob", "a very secret sentence")
    bob.device.poll()
    for path in tmp_path.rglob("*.state"):
        assert b"a very secret sentence" not in path.read_bytes()
