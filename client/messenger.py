"""What a user does: register, start sessions, send and receive, look after prekeys.

This module joins the protocol (pqsignal) to the network (net). It decides
nothing cryptographic itself; it calls the protocol and then moves the
resulting bytes.

Automatic messages (Bob's reply carrying CT3, Alice's confirmation) are
returned to the caller as ready-to-send payloads, so the same logic works
over HTTP (send/inbox commands) and over a live WebSocket (chat command).
"""

from dataclasses import dataclass, field

from client.net import IncomingPayload, ServerClient
from pqsignal.constants import (
    CONTENT_TYPE_CONTROL,
    CONTENT_TYPE_TEXT,
    MAX_PLAINTEXT_SIZE,
    ONE_TIME_PREKEY_BATCH,
    PQ_ONE_TIME_PREKEY_BATCH,
    PREKEY_REFILL_THRESHOLD,
)
from pqsignal.errors import IdentityChangedError, PQSignalError, SessionError
from pqsignal.keys import (
    IdentityKeyPair,
    IdentityPublicKeys,
    PrekeyStore,
    add_one_time_prekeys,
    current_last_resort_prekey,
    current_signed_prekey,
    expire_old_signed_prekeys,
    generate_identity,
    new_prekey_store,
    rotate_signed_prekeys,
)
from pqsignal.messages import (
    parse_bundle,
    serialize_identity,
    serialize_one_time_prekey,
    serialize_pq_prekey,
    serialize_signed_prekey,
)
from pqsignal.session import (
    ReceivedMessage,
    Session,
    SessionStatus,
    SessionStore,
    check_all_confirmation_timeouts,
    encrypt_for_peer,
    encrypt_for_session,
    receive_message,
    start_session_as_alice,
)


@dataclass
class Account:
    """Everything a user keeps on their own device.

    `known_identities` remembers each contact's identity keys the first time
    they are seen ("trust on first use"), so a later change can be flagged.
    """

    user_id: str
    server_url: str
    token: str
    identity: IdentityKeyPair
    prekeys: PrekeyStore
    sessions: SessionStore = field(default_factory=SessionStore)
    known_identities: dict[str, IdentityPublicKeys] = field(default_factory=dict)


@dataclass(frozen=True)
class IncomingEvent:
    """The result of processing one delivered message, ready to show to the user.

    `automatic_reply` is a payload the caller should send to `peer_id` now.
    `error` is set when the message was rejected (it is still acknowledged,
    so a bad message is not delivered again forever).
    """

    peer_id: str
    message: ReceivedMessage | None
    session_status: SessionStatus | None
    new_session: bool
    identity_changed: bool
    automatic_reply: bytes | None
    error: str | None


# ---------------------------------------------------------------------------
# Accounts and prekeys
# ---------------------------------------------------------------------------


def create_account(
    user_id: str,
    server: ServerClient,
    now: float,
    one_time_count: int = ONE_TIME_PREKEY_BATCH,
    pq_one_time_count: int = PQ_ONE_TIME_PREKEY_BATCH,
) -> Account:
    """Generate a new identity and prekeys, and register them with the server."""
    identity = generate_identity(user_id)
    prekeys = new_prekey_store(identity, now, one_time_count, pq_one_time_count)
    token = server.register(
        user_id=user_id,
        identity=serialize_identity(identity.public),
        signed_prekey=serialize_signed_prekey(current_signed_prekey(prekeys).public),
        pq_last_resort_prekey=serialize_pq_prekey(current_last_resort_prekey(prekeys).public),
        one_time_prekeys=[
            (prekey.key_id, serialize_one_time_prekey(prekey.public))
            for prekey in prekeys.one_time_prekeys.values()
        ],
        pq_one_time_prekeys=[
            (prekey.key_id, serialize_pq_prekey(prekey.public))
            for prekey in prekeys.pq_one_time_prekeys.values()
        ],
    )
    return Account(
        user_id=user_id, server_url=server.base_url, token=token, identity=identity, prekeys=prekeys
    )


def refill_prekeys(account: Account, server: ServerClient, now: float) -> int:
    """Upload a new batch of one-time prekeys when the server is running low.

    Returns how many prekeys were uploaded (0 if none were needed).
    """
    one_time_left, pq_one_time_left = server.count_prekeys()
    one_time_needed = ONE_TIME_PREKEY_BATCH if one_time_left < PREKEY_REFILL_THRESHOLD else 0
    pq_needed = PQ_ONE_TIME_PREKEY_BATCH if pq_one_time_left < PREKEY_REFILL_THRESHOLD else 0
    if one_time_needed == 0 and pq_needed == 0:
        return 0
    one_time, pq_one_time = add_one_time_prekeys(
        account.prekeys, account.identity, one_time_needed, pq_needed, now
    )
    server.upload_one_time_prekeys(
        [(prekey.key_id, serialize_one_time_prekey(prekey.public)) for prekey in one_time],
        [(prekey.key_id, serialize_pq_prekey(prekey.public)) for prekey in pq_one_time],
    )
    return len(one_time) + len(pq_one_time)


def rotate_prekeys_if_due(account: Account, server: ServerClient, now: float) -> bool:
    """Rotate the signed and last-resort prekeys on schedule, publish them, and delete
    retired ones whose grace period is over. Returns True if a rotation happened."""
    rotated = rotate_signed_prekeys(account.prekeys, account.identity, now)
    if rotated:
        server.replace_signed_prekeys(
            serialize_signed_prekey(current_signed_prekey(account.prekeys).public),
            serialize_pq_prekey(current_last_resort_prekey(account.prekeys).public),
        )
    expire_old_signed_prekeys(account.prekeys, now)
    return rotated


def maintain(account: Account, server: ServerClient, now: float) -> None:
    """Housekeeping before each command: prekeys, rotation and confirmation timeouts."""
    refill_prekeys(account, server, now)
    rotate_prekeys_if_due(account, server, now)
    check_all_confirmation_timeouts(account.sessions, now)


# ---------------------------------------------------------------------------
# Identities (trust on first use)
# ---------------------------------------------------------------------------


def remember_identity(account: Account, identity: IdentityPublicKeys) -> bool:
    """Record a contact's identity. Returns True if it differs from the one seen before.

    The change is recorded either way; the caller decides whether to warn.
    """
    previous = account.known_identities.get(identity.user_id)
    account.known_identities[identity.user_id] = identity
    return previous is not None and previous != identity


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------


def ensure_session(
    account: Account,
    server: ServerClient,
    peer_id: str,
    now: float,
    accept_new_identity: bool = False,
) -> Session:
    """Return the active session with `peer_id`, starting one from their bundle if needed.

    Raises IdentityChangedError if the peer's identity keys changed since we
    last saw them, unless the user has explicitly accepted the new identity.
    """
    session_id = account.sessions.active_session_ids.get(peer_id)
    if session_id is not None:
        session = account.sessions.sessions[peer_id][session_id]
        if session.status is not SessionStatus.FAILED:
            return session

    raw = server.fetch_bundle(peer_id)
    bundle = parse_bundle(raw.identity, raw.signed_prekey, raw.one_time_prekey, raw.pq_prekey)
    if bundle.identity.user_id != peer_id:
        raise SessionError("the server returned a bundle for a different user")
    known = account.known_identities.get(peer_id)
    if known is not None and known != bundle.identity and not accept_new_identity:
        raise IdentityChangedError(
            f"{peer_id}'s identity keys have changed. Compare safety numbers before continuing."
        )
    session = start_session_as_alice(account.sessions, account.identity, bundle, now)
    remember_identity(account, bundle.identity)
    return session


def send_text(
    account: Account,
    server: ServerClient,
    peer_id: str,
    text: str,
    now: float,
    accept_new_identity: bool = False,
) -> bytes:
    """Encrypt a text message for `peer_id` and return the payload to send."""
    body = text.encode()
    if len(body) > MAX_PLAINTEXT_SIZE:
        raise SessionError(f"message is longer than {MAX_PLAINTEXT_SIZE} bytes")
    ensure_session(account, server, peer_id, now, accept_new_identity)
    return encrypt_for_peer(account.sessions, peer_id, CONTENT_TYPE_TEXT, body)


# ---------------------------------------------------------------------------
# Receiving
# ---------------------------------------------------------------------------


def process_incoming(account: Account, incoming: IncomingPayload, now: float) -> IncomingEvent:
    """Decrypt and process one delivered message. Never raises for a bad message:
    a rejected message is reported in the event's `error` field."""
    try:
        result = receive_message(
            account.sessions,
            account.identity,
            account.prekeys,
            incoming.sender,
            incoming.payload,
            now,
        )
    except PQSignalError as error:
        session_status = _current_status(account, incoming.sender)
        return IncomingEvent(
            peer_id=incoming.sender,
            message=None,
            session_status=session_status,
            new_session=False,
            identity_changed=False,
            automatic_reply=None,
            error=f"{type(error).__name__}: {error}",
        )

    identity_changed = result.new_session and remember_identity(
        account, result.session.peer_identity
    )
    automatic_reply = (
        encrypt_for_session(result.session, CONTENT_TYPE_CONTROL, b"")
        if result.automatic_reply_due
        else None
    )
    return IncomingEvent(
        peer_id=result.peer_id,
        message=result.message,
        session_status=result.session.status,
        new_session=result.new_session,
        identity_changed=identity_changed,
        automatic_reply=automatic_reply,
        error=None,
    )


def _current_status(account: Account, peer_id: str) -> SessionStatus | None:
    """The status of the peer's active session, if there is one."""
    session_id = account.sessions.active_session_ids.get(peer_id)
    if session_id is None:
        return None
    return account.sessions.sessions[peer_id][session_id].status


def check_inbox(account: Account, server: ServerClient, now: float) -> list[IncomingEvent]:
    """Fetch, process and acknowledge every waiting message; send automatic replies."""
    events = []
    processed_ids = []
    for incoming in server.fetch_inbox():
        event = process_incoming(account, incoming, now)
        events.append(event)
        processed_ids.append(incoming.message_id)
        if event.automatic_reply is not None:
            server.send_message(event.peer_id, event.automatic_reply)
    server.acknowledge(processed_ids)
    return events
