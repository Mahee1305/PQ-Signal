"""Tests for the relay server's storage and HTTP/WebSocket endpoints."""

import base64
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from server.app import create_app
from server.store import ServerStore, StoreError


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def register(client: TestClient, user_id: str, one_time: int = 3, pq_one_time: int = 2) -> str:
    response = client.post(
        "/register",
        json={
            "user_id": user_id,
            "identity": b64(f"identity of {user_id}".encode()),
            "signed_prekey": b64(b"signed prekey"),
            "pq_last_resort_prekey": b64(b"last resort"),
            "one_time_prekeys": [
                {"key_id": i, "prekey": b64(f"opk {i}".encode())} for i in range(one_time)
            ],
            "pq_one_time_prekeys": [
                {"key_id": i, "prekey": b64(f"pqopk {i}".encode())} for i in range(pq_one_time)
            ],
        },
    )
    assert response.status_code == 200
    return str(response.json()["token"])


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    # Used as a context manager, the test client runs every request and
    # WebSocket on one shared event loop, as the real server does.
    with TestClient(create_app(str(tmp_path / "server.db"))) as test_client:
        yield test_client


def test_bundle_pops_one_time_prekeys_in_order(client: TestClient) -> None:
    register(client, "bob")
    alice = register(client, "alice")
    first = client.get("/bundle/bob", headers=auth(alice)).json()
    second = client.get("/bundle/bob", headers=auth(alice)).json()
    assert base64.b64decode(first["one_time_prekey"]) == b"opk 0"
    assert base64.b64decode(second["one_time_prekey"]) == b"opk 1"
    assert base64.b64decode(first["pq_prekey"]) == b"pqopk 0"


def test_server_falls_back_to_last_resort_when_pq_one_time_exhausted(client: TestClient) -> None:
    register(client, "bob", one_time=0, pq_one_time=1)
    alice = register(client, "alice")
    first = client.get("/bundle/bob", headers=auth(alice)).json()
    second = client.get("/bundle/bob", headers=auth(alice)).json()
    assert base64.b64decode(first["pq_prekey"]) == b"pqopk 0"
    assert base64.b64decode(second["pq_prekey"]) == b"last resort"
    assert second["one_time_prekey"] is None


def test_prekey_count_and_refill(client: TestClient) -> None:
    bob = register(client, "bob", one_time=1, pq_one_time=1)
    assert client.get("/prekeys/count", headers=auth(bob)).json() == {
        "one_time": 1,
        "pq_one_time": 1,
    }
    client.post(
        "/prekeys",
        headers=auth(bob),
        json={"one_time_prekeys": [{"key_id": 5, "prekey": b64(b"new")}]},
    )
    assert client.get("/prekeys/count", headers=auth(bob)).json()["one_time"] == 2


def test_duplicate_prekey_id_rejected(client: TestClient) -> None:
    bob = register(client, "bob", one_time=1)
    response = client.post(
        "/prekeys", headers=auth(bob), json={"one_time_prekeys": [{"key_id": 0, "prekey": "AA=="}]}
    )
    assert response.status_code == 409


def test_replace_signed_prekeys(client: TestClient) -> None:
    bob = register(client, "bob")
    alice = register(client, "alice")
    client.put(
        "/signed-prekeys",
        headers=auth(bob),
        json={"signed_prekey": b64(b"rotated"), "pq_last_resort_prekey": b64(b"rotated pq")},
    )
    bundle = client.get("/bundle/bob", headers=auth(alice)).json()
    assert base64.b64decode(bundle["signed_prekey"]) == b"rotated"


def test_duplicate_user_rejected(client: TestClient) -> None:
    register(client, "bob")
    response = client.post(
        "/register", json={"user_id": "bob", "identity": "AA==", "signed_prekey": "AA=="}
    )
    assert response.status_code == 409


@pytest.mark.parametrize("bad_id", ["", "Bob", "bob smith", "x" * 65, "bob/../admin"])
def test_invalid_user_id_rejected(client: TestClient, bad_id: str) -> None:
    response = client.post(
        "/register", json={"user_id": bad_id, "identity": "AA==", "signed_prekey": "AA=="}
    )
    assert response.status_code == 400


def test_unauthenticated_requests_rejected(client: TestClient) -> None:
    register(client, "bob")
    assert client.get("/bundle/bob").status_code == 401
    assert client.get("/bundle/bob", headers=auth("wrong")).status_code == 401
    assert client.post("/prekeys", json={}).status_code == 401
    assert client.get("/messages", headers=auth("wrong")).status_code == 401


def test_invalid_base64_rejected(client: TestClient) -> None:
    response = client.post(
        "/register", json={"user_id": "bob", "identity": "not base64!", "signed_prekey": "AA=="}
    )
    assert response.status_code == 400


def test_offline_messages_queued_and_delivered(client: TestClient) -> None:
    alice = register(client, "alice")
    bob = register(client, "bob")
    for text in (b"one", b"two", b"three"):
        client.post(
            "/messages", headers=auth(alice), json={"recipient": "bob", "payload": b64(text)}
        )
    messages = client.get("/messages", headers=auth(bob)).json()["messages"]
    assert [base64.b64decode(m["payload"]) for m in messages] == [b"one", b"two", b"three"]
    assert all(m["sender"] == "alice" for m in messages)
    # Messages stay until acknowledged.
    client.post(
        "/messages/ack", headers=auth(bob), json={"message_ids": [messages[0]["message_id"]]}
    )
    assert len(client.get("/messages", headers=auth(bob)).json()["messages"]) == 2


def test_message_to_unknown_user_rejected(client: TestClient) -> None:
    alice = register(client, "alice")
    response = client.post(
        "/messages", headers=auth(alice), json={"recipient": "nobody", "payload": "AA=="}
    )
    assert response.status_code == 404


def test_user_cannot_acknowledge_someone_elses_messages(client: TestClient) -> None:
    alice = register(client, "alice")
    bob = register(client, "bob")
    client.post("/messages", headers=auth(alice), json={"recipient": "bob", "payload": "AA=="})
    message_id = client.get("/messages", headers=auth(bob)).json()["messages"][0]["message_id"]
    client.post("/messages/ack", headers=auth(alice), json={"message_ids": [message_id]})
    assert len(client.get("/messages", headers=auth(bob)).json()["messages"]) == 1


def test_websocket_relays_live_and_queued_messages(client: TestClient) -> None:
    alice = register(client, "alice")
    bob = register(client, "bob")
    client.post(
        "/messages", headers=auth(alice), json={"recipient": "bob", "payload": b64(b"early")}
    )
    with client.websocket_connect(f"/ws?token={bob}") as bob_socket:
        queued = bob_socket.receive_json()
        assert base64.b64decode(queued["payload"]) == b"early"
        with client.websocket_connect(f"/ws?token={alice}") as alice_socket:
            alice_socket.send_json({"recipient": "bob", "payload": b64(b"live")})
            live = bob_socket.receive_json()
            assert base64.b64decode(live["payload"]) == b"live"
            assert live["sender"] == "alice"
        bob_socket.send_json({"ack": [queued["message_id"], live["message_id"]]})
        bob_socket.send_json({"recipient": "nobody", "payload": "AA=="})
        assert "error" in bob_socket.receive_json()
    assert client.get("/messages", headers=auth(bob)).json()["messages"] == []


def test_websocket_rejects_bad_token(client: TestClient) -> None:
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect("/ws?token=wrong") as socket,
    ):
        socket.receive_json()


def test_bundle_pop_is_atomic_under_concurrency(tmp_path: Path) -> None:
    store = ServerStore(str(tmp_path / "concurrent.db"))
    store.register_user("bob", b"id", b"spk", None, [(i, bytes([i])) for i in range(50)], [])
    with ThreadPoolExecutor(max_workers=8) as pool:
        bundles = list(pool.map(lambda _: store.pop_bundle("bob"), range(50)))
    handed_out = [bundle.one_time_prekey for bundle in bundles]
    assert len(set(handed_out)) == 50  # no one-time prekey was handed out twice
    assert store.pop_bundle("bob").one_time_prekey is None


def test_store_rejects_unknown_user_and_token(tmp_path: Path) -> None:
    store = ServerStore(str(tmp_path / "s.db"))
    with pytest.raises(StoreError):
        store.pop_bundle("nobody")
    with pytest.raises(StoreError):
        store.authenticate("no such token")


def test_token_is_not_stored_in_plain_text(tmp_path: Path) -> None:
    path = tmp_path / "s.db"
    token = ServerStore(str(path)).register_user("bob", b"id", b"spk", None, [], [])
    assert token.encode() not in path.read_bytes()
