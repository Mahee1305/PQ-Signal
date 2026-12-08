"""The relay server: a FastAPI app with HTTP endpoints and a WebSocket relay.

The server stores public prekeys and relays encrypted messages. It never sees
a private key or a plaintext, and it is treated as an attacker in our threat
model: everything it hands out is checked by the clients.

Messages stay queued in the database until the recipient acknowledges them,
so a dropped connection never loses a message.

Run it with:  uvicorn server.app:create_default_app --factory
"""

import base64
import binascii
import os
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from pqsignal.constants import (
    MAX_PREKEYS_PER_UPLOAD,
    MAX_UINT32,
    MAX_USER_ID_LENGTH,
    MAX_WIRE_MESSAGE_SIZE,
    USER_ID_ALLOWED_CHARACTERS,
)
from server.store import ServerStore, StoreError

DEFAULT_DATABASE_PATH = "server.db"
BEARER_PREFIX = "Bearer "

# HTTP status codes used below, named for readability.
HTTP_BAD_REQUEST = 400
HTTP_UNAUTHORIZED = 401
HTTP_NOT_FOUND = 404
HTTP_CONFLICT = 409
WEBSOCKET_POLICY_VIOLATION = 1008


# ---------------------------------------------------------------------------
# Request and response bodies (FastAPI validates these automatically)
# ---------------------------------------------------------------------------


class PrekeyUpload(BaseModel):
    """One one-time prekey: its ID and its public data (base64)."""

    key_id: int = Field(ge=0, le=MAX_UINT32)
    prekey: str


class RegisterRequest(BaseModel):
    """A new account: identity public keys and initial prekeys, all base64."""

    user_id: str
    identity: str
    signed_prekey: str
    pq_last_resort_prekey: str | None = None
    one_time_prekeys: list[PrekeyUpload] = Field(default=[], max_length=MAX_PREKEYS_PER_UPLOAD)
    pq_one_time_prekeys: list[PrekeyUpload] = Field(default=[], max_length=MAX_PREKEYS_PER_UPLOAD)


class RegisterResponse(BaseModel):
    """The secret token the new user must present on every later request."""

    token: str


class PrekeyUploadRequest(BaseModel):
    """More one-time prekeys for the authenticated user."""

    one_time_prekeys: list[PrekeyUpload] = Field(default=[], max_length=MAX_PREKEYS_PER_UPLOAD)
    pq_one_time_prekeys: list[PrekeyUpload] = Field(default=[], max_length=MAX_PREKEYS_PER_UPLOAD)


class SignedPrekeyRequest(BaseModel):
    """Replacement signed prekeys after a rotation."""

    signed_prekey: str
    pq_last_resort_prekey: str | None = None


class PrekeyCountResponse(BaseModel):
    """How many one-time prekeys of each kind the server still holds."""

    one_time: int
    pq_one_time: int


class BundleResponse(BaseModel):
    """A user's prekey bundle. The client verifies every signature in it."""

    identity: str
    signed_prekey: str
    one_time_prekey: str | None
    pq_prekey: str | None


class SendRequest(BaseModel):
    """An encrypted message for another user."""

    recipient: str
    payload: str


class DeliveredMessage(BaseModel):
    """An encrypted message waiting for (or pushed to) its recipient."""

    message_id: int
    sender: str
    payload: str


class InboxResponse(BaseModel):
    """All of the authenticated user's waiting messages."""

    messages: list[DeliveredMessage]


class AcknowledgeRequest(BaseModel):
    """IDs of messages the client has processed and the server may delete."""

    message_ids: list[int]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def to_base64(data: bytes) -> str:
    """Encode bytes for JSON."""
    return base64.b64encode(data).decode("ascii")


def from_base64(text: str, max_size: int = MAX_WIRE_MESSAGE_SIZE) -> bytes:
    """Decode base64 text from a request, rejecting bad or oversized input with HTTP 400."""
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as error:
        raise HTTPException(HTTP_BAD_REQUEST, "invalid base64 data") from error
    if len(data) > max_size:
        raise HTTPException(HTTP_BAD_REQUEST, "data too large")
    return data


def validate_user_id(user_id: str) -> str:
    """Allow only short lowercase IDs, so IDs are unambiguous and safe to display."""
    if not 0 < len(user_id) <= MAX_USER_ID_LENGTH or any(
        character not in USER_ID_ALLOWED_CHARACTERS for character in user_id
    ):
        raise HTTPException(HTTP_BAD_REQUEST, "invalid user ID")
    return user_id


def decode_prekey_list(prekeys: list[PrekeyUpload]) -> list[tuple[int, bytes]]:
    """Turn uploaded prekeys into (key_id, bytes) pairs for the store."""
    return [(prekey.key_id, from_base64(prekey.prekey)) for prekey in prekeys]


class ConnectionManager:
    """Keeps track of which users are connected over a WebSocket right now."""

    def __init__(self) -> None:
        self._connections: dict[str, WebSocket] = {}

    def connect(self, user_id: str, websocket: WebSocket) -> None:
        """Remember a user's live connection (a newer connection replaces an older one)."""
        self._connections[user_id] = websocket

    def disconnect(self, user_id: str, websocket: WebSocket) -> None:
        """Forget a connection, unless it has already been replaced."""
        if self._connections.get(user_id) is websocket:
            del self._connections[user_id]

    async def push(self, user_id: str, message: DeliveredMessage) -> None:
        """Send a message to a connected user. Offline users simply get it later."""
        websocket = self._connections.get(user_id)
        if websocket is None:
            return
        try:
            await websocket.send_json(message.model_dump())
        except (RuntimeError, WebSocketDisconnect):
            # The connection died; the message stays queued until acknowledged.
            self.disconnect(user_id, websocket)


# ---------------------------------------------------------------------------
# The application
# ---------------------------------------------------------------------------


def create_app(database_path: str) -> FastAPI:
    """Build the server application around one database file."""
    app = FastAPI(title="PQ-Signal relay server")
    store = ServerStore(database_path)
    connections = ConnectionManager()

    def current_user(authorization: Annotated[str, Header()] = "") -> str:
        """Resolve the 'Authorization: Bearer <token>' header to a user ID."""
        if not authorization.startswith(BEARER_PREFIX):
            raise HTTPException(HTTP_UNAUTHORIZED, "missing bearer token")
        try:
            return store.authenticate(authorization.removeprefix(BEARER_PREFIX))
        except StoreError as error:
            raise HTTPException(HTTP_UNAUTHORIZED, "invalid token") from error

    AuthenticatedUser = Annotated[str, Depends(current_user)]  # noqa: N806

    async def deliver(sender: str, recipient: str, payload: bytes) -> None:
        """Queue a message, then push it at once if the recipient is online."""
        if not store.user_exists(recipient):
            raise HTTPException(HTTP_NOT_FOUND, "unknown recipient")
        store.queue_message(sender, recipient, payload)
        # Push only the newest message; anything older was pushed already
        # or will be sent when the recipient reconnects.
        newest = store.pending_messages(recipient)[-1]
        await connections.push(
            recipient,
            DeliveredMessage(
                message_id=newest.message_id, sender=sender, payload=to_base64(newest.payload)
            ),
        )

    @app.post("/register")
    def register(request: RegisterRequest) -> RegisterResponse:
        """Create an account from a user's public keys."""
        user_id = validate_user_id(request.user_id)
        try:
            token = store.register_user(
                user_id=user_id,
                identity=from_base64(request.identity),
                signed_prekey=from_base64(request.signed_prekey),
                pq_last_resort_prekey=(
                    from_base64(request.pq_last_resort_prekey)
                    if request.pq_last_resort_prekey is not None
                    else None
                ),
                one_time_prekeys=decode_prekey_list(request.one_time_prekeys),
                pq_one_time_prekeys=decode_prekey_list(request.pq_one_time_prekeys),
            )
        except StoreError as error:
            raise HTTPException(HTTP_CONFLICT, str(error)) from error
        return RegisterResponse(token=token)

    @app.post("/prekeys")
    def upload_prekeys(request: PrekeyUploadRequest, user_id: AuthenticatedUser) -> None:
        """Add more one-time prekeys for the authenticated user."""
        try:
            store.add_one_time_prekeys(
                user_id,
                decode_prekey_list(request.one_time_prekeys),
                decode_prekey_list(request.pq_one_time_prekeys),
            )
        except StoreError as error:
            raise HTTPException(HTTP_CONFLICT, str(error)) from error

    @app.put("/signed-prekeys")
    def replace_signed_prekeys(request: SignedPrekeyRequest, user_id: AuthenticatedUser) -> None:
        """Replace the authenticated user's signed prekeys after a rotation."""
        store.replace_signed_prekeys(
            user_id,
            from_base64(request.signed_prekey),
            (
                from_base64(request.pq_last_resort_prekey)
                if request.pq_last_resort_prekey is not None
                else None
            ),
        )

    @app.get("/prekeys/count")
    def count_prekeys(user_id: AuthenticatedUser) -> PrekeyCountResponse:
        """Report how many one-time prekeys remain, so the client knows when to refill."""
        counts = store.count_prekeys(user_id)
        return PrekeyCountResponse(one_time=counts.one_time, pq_one_time=counts.pq_one_time)

    @app.get("/bundle/{target_user}")
    def fetch_bundle(target_user: str, user_id: AuthenticatedUser) -> BundleResponse:
        """Hand out a user's bundle, consuming one prekey of each one-time kind.

        Only registered users may fetch bundles, which makes it harder for an
        anonymous attacker to drain someone's one-time prekeys.
        """
        del user_id  # only needed to require authentication
        try:
            bundle = store.pop_bundle(validate_user_id(target_user))
        except StoreError as error:
            raise HTTPException(HTTP_NOT_FOUND, str(error)) from error
        return BundleResponse(
            identity=to_base64(bundle.identity),
            signed_prekey=to_base64(bundle.signed_prekey),
            one_time_prekey=(
                to_base64(bundle.one_time_prekey) if bundle.one_time_prekey is not None else None
            ),
            pq_prekey=to_base64(bundle.pq_prekey) if bundle.pq_prekey is not None else None,
        )

    @app.post("/messages")
    async def send_message(request: SendRequest, user_id: AuthenticatedUser) -> None:
        """Accept an encrypted message for another user."""
        await deliver(user_id, validate_user_id(request.recipient), from_base64(request.payload))

    @app.get("/messages")
    def inbox(user_id: AuthenticatedUser) -> InboxResponse:
        """List the authenticated user's waiting messages (they stay until acknowledged)."""
        return InboxResponse(
            messages=[
                DeliveredMessage(
                    message_id=message.message_id,
                    sender=message.sender,
                    payload=to_base64(message.payload),
                )
                for message in store.pending_messages(user_id)
            ]
        )

    @app.post("/messages/ack")
    def acknowledge(request: AcknowledgeRequest, user_id: AuthenticatedUser) -> None:
        """Delete messages the client has processed."""
        store.delete_messages(user_id, request.message_ids)

    @app.websocket("/ws")
    async def relay(websocket: WebSocket, token: str = "") -> None:
        """Live connection: push waiting messages, then relay new ones both ways.

        The client sends {"recipient", "payload"} to send a message, and
        {"ack": [message IDs]} to confirm messages it has processed.
        """
        try:
            user_id = store.authenticate(token)
        except StoreError:
            await websocket.close(code=WEBSOCKET_POLICY_VIOLATION)
            return

        await websocket.accept()
        connections.connect(user_id, websocket)
        try:
            # Deliver everything that arrived while the user was offline.
            for message in store.pending_messages(user_id):
                await websocket.send_json(
                    DeliveredMessage(
                        message_id=message.message_id,
                        sender=message.sender,
                        payload=to_base64(message.payload),
                    ).model_dump()
                )
            # Then handle whatever the client sends.
            while True:
                request = await websocket.receive_json()
                if "ack" in request:
                    store.delete_messages(user_id, [int(item) for item in request["ack"]])
                    continue
                try:
                    send = SendRequest.model_validate(request)
                    await deliver(
                        user_id, validate_user_id(send.recipient), from_base64(send.payload)
                    )
                except (HTTPException, ValueError) as error:
                    await websocket.send_json({"error": str(error)})
        except WebSocketDisconnect:
            pass
        finally:
            connections.disconnect(user_id, websocket)

    return app


def create_default_app() -> FastAPI:
    """Factory for uvicorn: the database path comes from PQSIGNAL_DATABASE."""
    return create_app(os.environ.get("PQSIGNAL_DATABASE", DEFAULT_DATABASE_PATH))
