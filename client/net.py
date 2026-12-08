"""Talking to the relay server: HTTP for setup and mailboxes, WebSocket for live chat.

This module only moves bytes. It never sees a key or a plaintext: callers
pass it public prekey blobs and encrypted payloads. Every failure becomes a
NetworkError, so callers handle one exception type.
"""

import base64
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import httpx
from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import WebSocketException

from pqsignal.errors import NetworkError

REQUEST_TIMEOUT_SECONDS = 15.0


@dataclass(frozen=True)
class RawBundle:
    """A bundle exactly as the server returned it (blobs, not yet parsed or verified)."""

    identity: bytes
    signed_prekey: bytes
    one_time_prekey: bytes | None
    pq_prekey: bytes | None


@dataclass(frozen=True)
class IncomingPayload:
    """An encrypted message delivered by the server."""

    message_id: int
    sender: str
    payload: bytes


def _to_base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _from_base64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def _optional_from_base64(text: str | None) -> bytes | None:
    return _from_base64(text) if text is not None else None


def _prekey_list(prekeys: list[tuple[int, bytes]]) -> list[dict[str, Any]]:
    return [{"key_id": key_id, "prekey": _to_base64(blob)} for key_id, blob in prekeys]


def parse_delivery(item: dict[str, Any]) -> IncomingPayload:
    """Turn one delivered-message object from the server into an IncomingPayload."""
    return IncomingPayload(
        message_id=int(item["message_id"]),
        sender=str(item["sender"]),
        payload=_from_base64(item["payload"]),
    )


class ServerClient:
    """One user's connection details for the relay server."""

    def __init__(
        self, base_url: str, token: str | None = None, http_client: httpx.Client | None = None
    ) -> None:
        """`http_client` lets tests pass an in-process test client instead of a real one."""
        self.base_url = base_url.rstrip("/")
        self.token = token
        self._http = http_client or httpx.Client(
            base_url=self.base_url, timeout=REQUEST_TIMEOUT_SECONDS
        )

    def _headers(self) -> dict[str, str]:
        if self.token is None:
            raise NetworkError("not registered: no account token")
        return {"Authorization": f"Bearer {self.token}"}

    def _request(self, method: str, path: str, authenticated: bool = True, **kwargs: Any) -> Any:
        """Send one HTTP request and return the decoded JSON body (or None)."""
        headers = self._headers() if authenticated else {}
        try:
            response = self._http.request(method, path, headers=headers, **kwargs)
        except httpx.HTTPError as error:
            raise NetworkError(f"cannot reach the server at {self.base_url}: {error}") from error
        if response.status_code >= httpx.codes.BAD_REQUEST:
            raise NetworkError(f"server refused {method} {path}: {response.text}")
        return response.json() if response.content else None

    # -- accounts and prekeys ----------------------------------------------------

    def register(
        self,
        user_id: str,
        identity: bytes,
        signed_prekey: bytes,
        pq_last_resort_prekey: bytes,
        one_time_prekeys: list[tuple[int, bytes]],
        pq_one_time_prekeys: list[tuple[int, bytes]],
    ) -> str:
        """Create the account and remember the returned token."""
        body = self._request(
            "POST",
            "/register",
            authenticated=False,
            json={
                "user_id": user_id,
                "identity": _to_base64(identity),
                "signed_prekey": _to_base64(signed_prekey),
                "pq_last_resort_prekey": _to_base64(pq_last_resort_prekey),
                "one_time_prekeys": _prekey_list(one_time_prekeys),
                "pq_one_time_prekeys": _prekey_list(pq_one_time_prekeys),
            },
        )
        self.token = str(body["token"])
        return self.token

    def upload_one_time_prekeys(
        self,
        one_time_prekeys: list[tuple[int, bytes]],
        pq_one_time_prekeys: list[tuple[int, bytes]],
    ) -> None:
        """Add more one-time prekeys on the server."""
        self._request(
            "POST",
            "/prekeys",
            json={
                "one_time_prekeys": _prekey_list(one_time_prekeys),
                "pq_one_time_prekeys": _prekey_list(pq_one_time_prekeys),
            },
        )

    def replace_signed_prekeys(self, signed_prekey: bytes, pq_last_resort_prekey: bytes) -> None:
        """Publish rotated signed prekeys."""
        self._request(
            "PUT",
            "/signed-prekeys",
            json={
                "signed_prekey": _to_base64(signed_prekey),
                "pq_last_resort_prekey": _to_base64(pq_last_resort_prekey),
            },
        )

    def count_prekeys(self) -> tuple[int, int]:
        """Return (one-time, PQ one-time) prekeys left on the server."""
        body = self._request("GET", "/prekeys/count")
        return int(body["one_time"]), int(body["pq_one_time"])

    def fetch_bundle(self, user_id: str) -> RawBundle:
        """Download another user's bundle (the server removes one-time prekeys as it does)."""
        body = self._request("GET", f"/bundle/{user_id}")
        return RawBundle(
            identity=_from_base64(body["identity"]),
            signed_prekey=_from_base64(body["signed_prekey"]),
            one_time_prekey=_optional_from_base64(body["one_time_prekey"]),
            pq_prekey=_optional_from_base64(body["pq_prekey"]),
        )

    # -- mailbox -----------------------------------------------------------------

    def send_message(self, recipient: str, payload: bytes) -> None:
        """Hand an encrypted message to the server for delivery."""
        self._request(
            "POST", "/messages", json={"recipient": recipient, "payload": _to_base64(payload)}
        )

    def fetch_inbox(self) -> list[IncomingPayload]:
        """Download every waiting message (they stay on the server until acknowledged)."""
        body = self._request("GET", "/messages")
        return [parse_delivery(item) for item in body["messages"]]

    def acknowledge(self, message_ids: list[int]) -> None:
        """Tell the server these messages were processed and can be deleted."""
        if message_ids:
            self._request("POST", "/messages/ack", json={"message_ids": message_ids})

    # -- live connection -----------------------------------------------------------

    def websocket_url(self) -> str:
        """The WebSocket address for live delivery."""
        if self.token is None:
            raise NetworkError("not registered: no account token")
        scheme_fixed = self.base_url.replace("https://", "wss://").replace("http://", "ws://")
        return f"{scheme_fixed}/ws?token={self.token}"

    @asynccontextmanager
    async def live_connection(self) -> AsyncIterator["LiveConnection"]:
        """Open a WebSocket for live chat: `async with client.live_connection() as live:`."""
        try:
            async with connect(self.websocket_url()) as websocket:
                yield LiveConnection(websocket)
        except (OSError, WebSocketException) as error:
            raise NetworkError(f"live connection failed: {error}") from error


class LiveConnection:
    """An open WebSocket to the server."""

    def __init__(self, websocket: ClientConnection) -> None:
        self._websocket = websocket

    async def send(self, recipient: str, payload: bytes) -> None:
        """Send an encrypted message."""
        await self._websocket.send(
            json.dumps({"recipient": recipient, "payload": _to_base64(payload)})
        )

    async def acknowledge(self, message_ids: list[int]) -> None:
        """Confirm processed messages so the server deletes them."""
        await self._websocket.send(json.dumps({"ack": message_ids}))

    async def receive(self) -> IncomingPayload | str:
        """Wait for the next delivery. Returns an IncomingPayload, or the text of a server error."""
        item = json.loads(await self._websocket.recv())
        if "error" in item:
            return str(item["error"])
        return parse_delivery(item)
