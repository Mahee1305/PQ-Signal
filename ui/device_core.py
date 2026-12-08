"""One user's device: their keys, their chats, and what their screen shows.

A device behaves like a phone running PQ-Signal. It holds only its own
user's keys, in a file encrypted under that user's password. All
cryptography happens here, in Python; the browser only displays what this
module returns, and never receives a secret.

The device checks its mailbox about once a second (see device_app.py),
processes what arrived, sends any automatic replies (CT3, the confirmation
tag), and saves its state.
"""

import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import segno

from client.messenger import (
    Account,
    create_account,
    maintain,
    process_incoming,
    send_text,
)
from client.net import IncomingPayload, ServerClient
from pqsignal.constants import (
    ACCOUNT_TOKEN_BYTES,
    DEMO_CLOCK_SKIP_SECONDS,
    MIN_PASSWORD_LENGTH,
)
from pqsignal.errors import PQSignalError
from pqsignal.fingerprint import build_safety_qr_payload, format_safety_number
from pqsignal.ratchet import Role
from pqsignal.session import (
    Session,
    SessionStatus,
    check_all_confirmation_timeouts,
)
from ui import inspector
from ui.protected_state import (
    StateKey,
    load_protected_state,
    new_state_key,
    save_protected_state,
    state_path,
)

QR_SCALE = 3

STATUS_LABELS = {
    SessionStatus.UNCONFIRMED: "waiting for post-quantum confirmation",
    SessionStatus.CONFIRMED: "post-quantum authenticated",
    SessionStatus.TIMED_OUT: "confirmation never arrived: possible impersonation",
    SessionStatus.FAILED: "confirmation failed: session closed",
}


class DeviceError(Exception):
    """A request the device refuses, with a message for the user."""


class NotLoggedInError(DeviceError):
    """The request needs a logged-in user."""


@dataclass
class ChatEntry:
    """One message shown in a chat. Incoming messages carry a verification badge."""

    outgoing: bool
    text: str
    at: float
    session_id: bytes
    verified: bool


@dataclass
class DeviceState:
    """Everything the device saves (encrypted) for one user."""

    account: Account
    chats: dict[str, list[ChatEntry]] = field(default_factory=dict)
    inspectors: dict[str, inspector.PeerInspector] = field(default_factory=dict)
    clock_offset: float = 0.0


@dataclass
class LoggedIn:
    """The unlocked state of the user currently logged in, kept only in memory."""

    username: str
    token: str
    state: DeviceState
    state_key: StateKey
    server: ServerClient


class Device:
    """A single device. One user is logged in at a time, like on a phone."""

    def __init__(
        self, state_directory: Path, server_url: str, http_client: httpx.Client | None = None
    ) -> None:
        self.state_directory = state_directory
        self.server_url = server_url
        self._http_client = http_client
        self._session: LoggedIn | None = None
        # The browser and the background mailbox check run at the same time.
        self._lock = threading.Lock()

    # -- logging in -----------------------------------------------------------

    def _server(self, token: str | None = None) -> ServerClient:
        return ServerClient(self.server_url, token, http_client=self._http_client)

    def register(self, username: str, password: str) -> str:
        """Create a new identity, upload its prekeys, and save it encrypted."""
        if len(password) < MIN_PASSWORD_LENGTH:
            raise DeviceError(f"the password needs at least {MIN_PASSWORD_LENGTH} characters")
        if state_path(self.state_directory, username).exists():
            raise DeviceError(f"{username} already has an account on this device")
        with self._lock:
            server = self._server()
            try:
                account = create_account(username, server, time.time())
            except PQSignalError as error:
                raise DeviceError(f"registration failed: {error}") from error
            state = DeviceState(account=account)
            state_key = new_state_key(password)
            save_protected_state(
                state, state_path(self.state_directory, username), username, state_key
            )
            return self._start_session(username, state, state_key, server)

    def login(self, username: str, password: str) -> str:
        """Unlock a saved account with its password."""
        with self._lock:
            state, state_key = load_protected_state(
                state_path(self.state_directory, username), username, password, DeviceState
            )
            server = self._server(state.account.token)
            return self._start_session(username, state, state_key, server)

    def _start_session(
        self, username: str, state: DeviceState, state_key: StateKey, server: ServerClient
    ) -> str:
        """Remember the unlocked account and hand the browser a random session token."""
        token = secrets.token_urlsafe(ACCOUNT_TOKEN_BYTES)
        self._session = LoggedIn(username, token, state, state_key, server)
        return token

    def logout(self, token: str) -> None:
        """Forget the unlocked state (the saved file stays encrypted)."""
        with self._lock:
            self._require(token)
            self._session = None

    def _require(self, token: str) -> LoggedIn:
        """The logged-in user, if `token` is theirs."""
        if self._session is None or not secrets.compare_digest(token, self._session.token):
            raise NotLoggedInError("please log in")
        return self._session

    def username(self, token: str) -> str:
        """Who is logged in."""
        return self._require(token).username

    # -- time -----------------------------------------------------------------

    def _now(self, logged_in: LoggedIn) -> float:
        """The device clock. The demo can move it forward to show the timeout."""
        return time.time() + logged_in.state.clock_offset

    def skip_day(self, token: str) -> None:
        """Demo control: move this device's clock forward one day, then apply timeouts."""
        with self._lock:
            logged_in = self._require(token)
            logged_in.state.clock_offset += DEMO_CLOCK_SKIP_SECONDS
            self._apply_timeouts(logged_in)
            self._save(logged_in)

    # -- sending ----------------------------------------------------------------

    def start_chat(self, token: str, peer: str) -> None:
        """Add a contact to the chat list. The session starts with the first message."""
        with self._lock:
            logged_in = self._require(token)
            if peer == logged_in.username:
                raise DeviceError("you cannot chat with yourself")
            logged_in.state.chats.setdefault(peer, [])
            self._save(logged_in)

    def send(self, token: str, peer: str, text: str) -> None:
        """Encrypt and send a text message, starting a session first if needed."""
        with self._lock:
            logged_in = self._require(token)
            state = logged_in.state
            account = state.account
            log = state.inspectors.setdefault(peer, inspector.PeerInspector())
            now = self._now(logged_in)
            had_session = self._active_session(account, peer) is not None
            try:
                payload = send_text(account, logged_in.server, peer, text, now)
                logged_in.server.send_message(peer, payload)
            except PQSignalError as error:
                raise DeviceError(str(error)) from error

            session = self._active_session(account, peer)
            if session is None:
                raise DeviceError("the session could not be started")
            if not had_session:
                inspector.describe_alice_handshake(log, session, now)
            inspector.observe_sent(log, session, logged_in.username, payload, now)
            state.chats.setdefault(peer, []).append(
                ChatEntry(
                    outgoing=True, text=text, at=now, session_id=session.session_id, verified=True
                )
            )
            self._save(logged_in)

    # -- receiving ----------------------------------------------------------------

    def poll(self) -> int:
        """Check the mailbox once: process messages, send automatic replies, save.

        Returns how many messages were processed. Does nothing if nobody is
        logged in. Called about once a second by the device app.
        """
        with self._lock:
            logged_in = self._session
            if logged_in is None:
                return 0
            state = logged_in.state
            delivered = logged_in.server.fetch_inbox()
            for incoming in delivered:
                self._process(logged_in, incoming.sender, incoming.payload, incoming.message_id)
            logged_in.server.acknowledge([item.message_id for item in delivered])
            changed = self._apply_timeouts(logged_in) or bool(delivered)
            if delivered:
                maintain(state.account, logged_in.server, self._now(logged_in))
            if changed:
                self._save(logged_in)
            return len(delivered)

    def _process(self, logged_in: LoggedIn, sender: str, payload: bytes, message_id: int) -> None:
        """Process one delivered message and record what happened."""
        state = logged_in.state
        account = state.account
        now = self._now(logged_in)
        log = state.inspectors.setdefault(sender, inspector.PeerInspector())
        before = self._statuses(account)

        event = process_incoming(account, IncomingPayload(message_id, sender, payload), now)
        if event.error is not None:
            inspector.describe_rejected(log, event.error, now)
            return
        session = inspector.find_session(account.sessions, sender, payload)
        if session is None:
            return
        if event.identity_changed:
            inspector.describe_identity_change(log, sender, now)
        if event.new_session:
            inspector.describe_bob_handshake(log, session, payload, now)
        inspector.observe_received(log, session, payload, now)
        if event.message is not None:
            state.chats.setdefault(sender, []).append(
                ChatEntry(
                    outgoing=False,
                    text=event.message.body.decode(errors="replace"),
                    at=now,
                    session_id=session.session_id,
                    verified=event.message.verified,
                )
            )
        if event.automatic_reply is not None:
            logged_in.server.send_message(sender, event.automatic_reply)
            inspector.observe_sent(log, session, logged_in.username, event.automatic_reply, now)
        self._record_status_changes(logged_in, before)

    def _apply_timeouts(self, logged_in: LoggedIn) -> bool:
        """Move sessions that waited too long to TIMED_OUT. Returns True if any changed."""
        before = self._statuses(logged_in.state.account)
        check_all_confirmation_timeouts(logged_in.state.account.sessions, self._now(logged_in))
        return self._record_status_changes(logged_in, before)

    def _statuses(self, account: Account) -> dict[bytes, SessionStatus]:
        """A snapshot of every session's status, to detect changes."""
        return {
            session.session_id: session.status
            for sessions in account.sessions.sessions.values()
            for session in sessions.values()
        }

    def _record_status_changes(
        self, logged_in: LoggedIn, before: dict[bytes, SessionStatus]
    ) -> bool:
        """Explain every status change in the drawer, and re-badge confirmed chats."""
        state = logged_in.state
        changed = False
        for peer, sessions in state.account.sessions.sessions.items():
            for session in sessions.values():
                previous = before.get(session.session_id, SessionStatus.UNCONFIRMED)
                if session.status is previous:
                    continue
                changed = True
                log = state.inspectors.setdefault(peer, inspector.PeerInspector())
                inspector.describe_status_change(log, session, previous, self._now(logged_in))
                if session.status is SessionStatus.CONFIRMED:
                    self._mark_verified(state, peer, session)
        return changed

    def _mark_verified(self, state: DeviceState, peer: str, session: Session) -> None:
        """Retroactive verification: every message of a confirmed session is authentic."""
        for entry in state.chats.get(peer, []):
            if entry.session_id == session.session_id:
                entry.verified = True

    # -- what the screen shows ------------------------------------------------------

    def _active_session(self, account: Account, peer: str) -> Session | None:
        session_id = account.sessions.active_session_ids.get(peer)
        if session_id is None:
            return None
        return account.sessions.sessions[peer][session_id]

    def contacts(self, token: str) -> list[dict[str, Any]]:
        """The chat list: each contact with their last message and session status."""
        with self._lock:
            logged_in = self._require(token)
            state = logged_in.state
            peers = set(state.chats) | set(state.account.sessions.sessions)
            rows = []
            for peer in peers:
                entries = state.chats.get(peer, [])
                last = entries[-1] if entries else None
                session = self._active_session(state.account, peer)
                rows.append(
                    {
                        "peer": peer,
                        "last_text": last.text if last else "",
                        "last_at": last.at if last else 0.0,
                        "status": session.status.value if session else "none",
                    }
                )
            return sorted(rows, key=lambda row: row["last_at"], reverse=True)

    def chat(self, token: str, peer: str) -> dict[str, Any]:
        """One chat: messages with badges, session status, and the drawer's events."""
        with self._lock:
            logged_in = self._require(token)
            state = logged_in.state
            session = self._active_session(state.account, peer)
            log = state.inspectors.get(peer, inspector.PeerInspector())
            return {
                "peer": peer,
                "status": session.status.value if session else "none",
                "status_label": STATUS_LABELS[session.status] if session else "no session yet",
                "role": (
                    "initiator" if session and session.ratchet.role is Role.ALICE else "responder"
                ),
                "transcript": inspector.short_transcript(session.session_id) if session else "",
                "messages": [
                    {"outgoing": e.outgoing, "text": e.text, "at": e.at, "verified": e.verified}
                    for e in state.chats.get(peer, [])
                ],
                "events": [
                    {"tab": e.tab, "title": e.title, "lines": e.lines, "tone": e.tone}
                    for e in log.events
                ],
            }

    def safety(self, token: str, peer: str) -> dict[str, str]:
        """The safety number and a QR code of both full fingerprints."""
        with self._lock:
            logged_in = self._require(token)
            account = logged_in.state.account
            peer_identity = account.known_identities.get(peer)
            if peer_identity is None:
                raise DeviceError("exchange a message first to learn their identity keys")
            payload = build_safety_qr_payload(account.identity.public, peer_identity)
            return {
                "number": format_safety_number(account.identity.public, peer_identity),
                "qr": segno.make(payload, error="m").svg_data_uri(scale=QR_SCALE),
            }

    # -- saving ------------------------------------------------------------------------

    def _save(self, logged_in: LoggedIn) -> None:
        """Encrypt and save the logged-in user's state."""
        save_protected_state(
            logged_in.state,
            state_path(self.state_directory, logged_in.username),
            logged_in.username,
            logged_in.state_key,
        )
