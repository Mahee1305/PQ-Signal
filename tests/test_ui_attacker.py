"""Tests for the attacker console: the tap, Run Shor, the attacks, impersonation, evidence."""

import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from server.app import create_app as create_server
from tests.ui_helpers import PASSWORD
from ui.attacker_app import AttackerConsole, create_app, parse_script
from ui.device_app import create_app as create_device_app
from ui.device_core import Device


@pytest.fixture
def setup(tmp_path: Path) -> Iterator[tuple[TestClient, TestClient, Path]]:
    """(relay server, attacker console) wired together; devices use the console's tap."""
    with TestClient(create_server(str(tmp_path / "server.db"))) as relay:
        console = TestClient(create_app(AttackerConsole("http://testserver", http_client=relay)))
        yield relay, console, tmp_path


def phone(
    console: TestClient, directory: Path, name: str
) -> tuple[Device, TestClient, dict[str, str]]:
    """A device whose server address is the console's tap."""
    tap = TestClient(console.app, base_url="http://testserver/relay")
    device = Device(directory, "http://testserver/relay", http_client=tap)
    web = TestClient(create_device_app(device, background_polling=False))
    token = web.post("/api/register", json={"username": name, "password": PASSWORD}).json()["token"]
    return device, web, {"Authorization": f"Bearer {token}"}


def test_tap_forwards_and_records_only_ciphertext(
    setup: tuple[TestClient, TestClient, Path],
) -> None:
    _, console, tmp_path = setup
    _, alice_web, alice_headers = phone(console, tmp_path / "a", "alice")
    bob, _, _ = phone(console, tmp_path / "b", "bob")
    alice_web.post("/api/chats/bob", json={"text": "meet at noon"}, headers=alice_headers)
    bob.poll()
    traffic = console.get("/api/traffic").json()
    routes = {(record["sender"], record["recipient"]) for record in traffic}
    assert ("alice", "bob") in routes and ("bob", "alice") in routes
    first = traffic[-1]
    assert first["kind"] == "handshake + message"
    assert b"meet at noon".hex() not in str(traffic)


def test_run_shor(setup: tuple[TestClient, TestClient, Path]) -> None:
    _, console, _ = setup
    recordings = console.post(
        "/api/shor/record", json={"script": "alice: hi\nbob: code 4242"}
    ).json()
    assert len(recordings["classical"]) == 2 and len(recordings["pq"]) > 2
    classical = console.post("/api/shor/break", json={"pq_enabled": False, "index": 1}).json()
    pq = console.post("/api/shor/break", json={"pq_enabled": True, "index": 1}).json()
    assert classical["readable"] and classical["plaintext"] == "code 4242"
    assert not pq["readable"]


def test_bad_script_rejected(setup: tuple[TestClient, TestClient, Path]) -> None:
    _, console, _ = setup
    assert console.post("/api/shor/record", json={"script": "no colon here"}).status_code == 400
    assert parse_script("alice: hi\n\nbob: hey") == [("alice", "hi"), ("bob", "hey")]


def test_attack_endpoint(setup: tuple[TestClient, TestClient, Path]) -> None:
    _, console, _ = setup
    assert console.post("/api/attacks/replay?pq_enabled=false").json()["outcome"] == "succeeded"
    assert console.post("/api/attacks/replay?pq_enabled=true").json()["outcome"] == "blocked"
    assert console.post("/api/attacks/nonsense?pq_enabled=true").status_code == 400


def test_live_impersonation_against_a_real_device(
    setup: tuple[TestClient, TestClient, Path],
) -> None:
    _, console, tmp_path = setup
    bob, bob_web, bob_headers = phone(console, tmp_path / "b", "bob")
    started = console.post(
        "/api/impersonation/start", json={"target": "bob", "text": "send the report"}
    )
    assert started.status_code == 200
    bob.poll()  # Bob's device receives the forgery and auto-replies with CT3
    chat = bob_web.get("/api/chats/dave", headers=bob_headers).json()
    assert chat["messages"][0]["verified"] is False
    log = console.post("/api/impersonation/check").json()
    assert any("Cannot read bob's reply" in line for line in log)
    bob_web.post("/api/demo/skip-day", headers=bob_headers)
    assert bob_web.get("/api/chats/dave", headers=bob_headers).json()["status"] == "timed_out"


def test_evidence(setup: tuple[TestClient, TestClient, Path]) -> None:
    _, console, _ = setup
    evidence = console.get("/api/evidence").json()
    assert len(evidence["proverif"]) == 10
    assert evidence["sizes"][0]["post_quantum"] == 15_238
    if shutil.which("proverif") is None:
        assert console.post("/api/evidence/proverif").status_code == 400
