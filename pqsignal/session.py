"""Sessions: the handshake, the ratchet and Alice's confirmation put together.

A session is one run of the protocol between two people. Sessions are
stored per peer and keyed by their transcript hash T, and are never merged.

Authentication of each side:

* Bob is authenticated from Alice's first message: only he can recover SS2,
  so only he can read her messages or produce valid replies.
* Alice is authenticated after one round trip. Bob's first reply carries
  CT3 (encapsulated to Alice's identity key); Alice proves she recovered SS3
  with a confirmation tag on her next chain. Until then Bob shows her
  messages as "unverified".

Bob's view of a session:

    UNCONFIRMED  waiting for Alice's confirmation; her messages are unverified
    CONFIRMED    a valid tag arrived; every message, earlier ones included,
                 is verified (retroactive verification)
    TIMED_OUT    confirmation never came in time: impersonation warning.
                 A valid tag arriving later still confirms the session.
    FAILED       a message decrypted on Alice's post-CT3 chain without a
                 valid tag: a protocol violation, the session is closed

A message that fails to decrypt never changes any state, so garbage sent by
an attacker cannot move a session to FAILED.
"""

import hmac
from dataclasses import dataclass, field
from enum import Enum

from pqsignal.constants import (
    AUTO_CONFIRM_ON_CT3,
    AUTO_HEAL_AFTER_RECEIVED,
    AUTO_REPLY_ON_NEW_SESSION,
    CONFIRMATION_TAG_SIZE,
    CONFIRMATION_TIMEOUT_SECONDS,
    CONTENT_TYPE_TEXT,
    LABEL_CONFIRM,
    MAX_UNCONFIRMED_MESSAGES,
    MAX_UNCONFIRMED_SESSIONS_PER_PEER,
)
from pqsignal.encoding import encode_fields
from pqsignal.errors import ConfirmationError, DecryptionError, PQSignalError, SessionError
from pqsignal.handshake import (
    accept_handshake_as_bob,
    compute_prefix_id,
    consume_prekeys_after_success,
    start_handshake_as_alice,
)
from pqsignal.keys import IdentityKeyPair, IdentityPublicKeys, PrekeyBundle, PrekeyStore
from pqsignal.messages import (
    InitialMessage,
    InitialPrefix,
    RatchetMessage,
    encode_plaintext,
    parse_plaintext,
    parse_wire_message,
    serialize_prefix,
    serialize_wire_message,
)
from pqsignal.primitives.kdf import hmac_sha512
from pqsignal.ratchet import (
    DecryptionResult,
    RatchetState,
    Role,
    decrypt_message,
    encrypt_message,
    init_ratchet_as_alice,
    init_ratchet_as_bob,
)

# Alice's chain numbers (as Bob counts them): her first chain is before CT3,
# her second chain is the first one after CT3 and must carry the tag.
ALICE_FIRST_CHAIN = 1
ALICE_FIRST_CHAIN_AFTER_CT3 = 2

# Alice's own sending chain that carries the tag.
ALICE_CONFIRMATION_CHAIN = 2


class SessionStatus(Enum):
    """How far a session's authentication has got (see the module docstring)."""

    UNCONFIRMED = "unconfirmed"
    CONFIRMED = "confirmed"
    TIMED_OUT = "timed_out"
    FAILED = "failed"


@dataclass
class ReceivedMessage:
    """A text message shown to the user, with its current verification badge."""

    body: bytes
    received_at: float
    chain_number: int
    verified: bool


@dataclass
class Session:
    """One session with one peer.

    * `pending_prefix`: on Alice's side, the handshake prefix she repeats on
      every message until Bob's first reply arrives.
    * `confirmation_sent`: whether Alice has sent her confirmation tag.
    * `unconfirmed_message_count`: messages Bob received before confirmation.
    * `received_since_last_send`: used by the optional automatic healing.
    """

    session_id: bytes
    peer_id: str
    peer_identity: IdentityPublicKeys
    ratchet: RatchetState
    created_at: float
    prefix_id: bytes
    status: SessionStatus = SessionStatus.UNCONFIRMED
    pending_prefix: InitialPrefix | None = None
    confirmation_sent: bool = False
    unconfirmed_message_count: int = 0
    received_since_last_send: int = 0
    received_messages: list[ReceivedMessage] = field(default_factory=list)


@dataclass
class SessionStore:
    """All of a user's sessions.

    * sessions[peer][T] holds every session with a peer;
    * active_session_ids[peer] is the session we send on;
    * prefix_index[prefix ID] finds the session an initial prefix started.
    """

    sessions: dict[str, dict[bytes, Session]] = field(default_factory=dict)
    active_session_ids: dict[str, bytes] = field(default_factory=dict)
    prefix_index: dict[bytes, tuple[str, bytes]] = field(default_factory=dict)


@dataclass(frozen=True)
class ReceiveResult:
    """What a received message turned out to be.

    `message` is None for automatic control messages, which are not shown.
    `automatic_reply_due` asks the caller to send an empty control message
    now (Bob's reply carrying CT3, Alice's confirmation, or healing).
    """

    peer_id: str
    session: Session
    message: ReceivedMessage | None
    new_session: bool
    automatic_reply_due: bool


# ---------------------------------------------------------------------------
# The confirmation tag
# ---------------------------------------------------------------------------


def compute_confirmation_tag(
    confirmation_key: bytes, transcript_hash: bytes, identity_ciphertext: bytes
) -> bytes:
    """tag = HMAC-SHA-512(K_conf, label || T || CT3).

    Only someone who recovered SS3 has K_conf. Binding T and CT3 means a tag
    from one session can never be reused in another.
    """
    return hmac_sha512(
        confirmation_key, encode_fields([LABEL_CONFIRM, transcript_hash, identity_ciphertext])
    )


def verify_confirmation_tag(ratchet: RatchetState, tag: bytes | None) -> None:
    """Check Alice's tag in constant time. Raises ConfirmationError if missing or wrong."""
    if ratchet.confirmation_key is None or ratchet.identity_ciphertext is None:
        raise ConfirmationError("no confirmation is expected in this session")
    if tag is None or len(tag) != CONFIRMATION_TAG_SIZE:
        raise ConfirmationError("confirmation tag is missing")
    expected = compute_confirmation_tag(
        ratchet.confirmation_key, ratchet.transcript_hash, ratchet.identity_ciphertext
    )
    if not hmac.compare_digest(tag, expected):
        raise ConfirmationError("confirmation tag is wrong")


def _confirmation_tag_due(session: Session) -> bytes | None:
    """Alice attaches the tag to every message of her first chain after CT3."""
    ratchet = session.ratchet
    if (
        ratchet.role is Role.ALICE
        and ratchet.sending_chain_count == ALICE_CONFIRMATION_CHAIN
        and ratchet.confirmation_key is not None
        and ratchet.identity_ciphertext is not None
    ):
        return compute_confirmation_tag(
            ratchet.confirmation_key, ratchet.transcript_hash, ratchet.identity_ciphertext
        )
    return None


# ---------------------------------------------------------------------------
# Session bookkeeping
# ---------------------------------------------------------------------------


def _add_session(store: SessionStore, session: Session) -> None:
    """Store a session and index it by its prefix ID."""
    store.sessions.setdefault(session.peer_id, {})[session.session_id] = session
    store.prefix_index[session.prefix_id] = (session.peer_id, session.session_id)


def select_active_session(store: SessionStore, peer_id: str) -> Session:
    """The session we send on for this peer. Raises SessionError if there is none."""
    session_id = store.active_session_ids.get(peer_id)
    if session_id is None:
        raise SessionError(f"no session with {peer_id}")
    return store.sessions[peer_id][session_id]


def _has_confirmed_active_session(store: SessionStore, peer_id: str) -> bool:
    """True if the peer's active session is already confirmed."""
    session_id = store.active_session_ids.get(peer_id)
    if session_id is None:
        return False
    return store.sessions[peer_id][session_id].status is SessionStatus.CONFIRMED


def _count_unconfirmed_sessions(store: SessionStore, peer_id: str) -> int:
    """How many of the peer's sessions are still waiting for confirmation."""
    return sum(
        session.status in (SessionStatus.UNCONFIRMED, SessionStatus.TIMED_OUT)
        for session in store.sessions.get(peer_id, {}).values()
    )


def _require_usable(session: Session) -> None:
    """A FAILED session is closed: refuse to send or receive on it."""
    if session.status is SessionStatus.FAILED:
        raise SessionError(f"the session with {session.peer_id} failed and is closed")


def mark_retroactively_verified(session: Session) -> None:
    """Once a session is confirmed, every message it delivered came from Alice.

    A session started by an impersonator can never be confirmed (that needs
    SS3), and nobody can inject into a genuine session without SK (that
    needs SS1 and SS2). So confirmation proves all earlier messages too.
    """
    for message in session.received_messages:
        message.verified = True


def check_confirmation_timeout(session: Session, now: float) -> None:
    """Move an unconfirmed session of Bob's to TIMED_OUT once it waited too long.

    A forger can never confirm, so this timeout is how an impersonation of
    Alice is actually detected.
    """
    if session.ratchet.role is not Role.BOB or session.status is not SessionStatus.UNCONFIRMED:
        return
    waited_too_long = now - session.created_at >= CONFIRMATION_TIMEOUT_SECONDS
    too_many_messages = session.unconfirmed_message_count > MAX_UNCONFIRMED_MESSAGES
    if waited_too_long or too_many_messages:
        session.status = SessionStatus.TIMED_OUT


def check_all_confirmation_timeouts(store: SessionStore, now: float) -> None:
    """Apply check_confirmation_timeout to every session (called by the client)."""
    for peer_sessions in store.sessions.values():
        for session in peer_sessions.values():
            check_confirmation_timeout(session, now)


# ---------------------------------------------------------------------------
# Starting a session (Alice)
# ---------------------------------------------------------------------------


def start_session_as_alice(
    store: SessionStore, identity: IdentityKeyPair, bundle: PrekeyBundle, now: float
) -> Session:
    """Run the handshake with Bob's bundle and make the new session the active one."""
    handshake = start_handshake_as_alice(identity, bundle)
    session = Session(
        session_id=handshake.transcript_hash,
        peer_id=handshake.bob_identity.user_id,
        peer_identity=handshake.bob_identity,
        ratchet=init_ratchet_as_alice(
            handshake.session_key,
            handshake.transcript_hash,
            handshake.bob_signed_prekey_public,
            identity.kem,
        ),
        created_at=now,
        prefix_id=compute_prefix_id(serialize_prefix(handshake.prefix)),
        pending_prefix=handshake.prefix,
    )
    _add_session(store, session)
    store.active_session_ids[session.peer_id] = session.session_id
    return session


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------


def encrypt_for_session(session: Session, content_type: bytes, body: bytes) -> bytes:
    """Encrypt a message on a specific session and return the wire bytes.

    Adds Alice's confirmation tag when it is due, and repeats the handshake
    prefix until Bob has replied.
    """
    _require_usable(session)
    tag = _confirmation_tag_due(session)
    ratchet_message = encrypt_message(
        session.ratchet, encode_plaintext(content_type, body), confirmation_tag=tag
    )
    if tag is not None:
        session.confirmation_sent = True
    session.received_since_last_send = 0
    if session.pending_prefix is not None:
        # Bob has not replied yet, so he may not have the session: repeat the prefix.
        return serialize_wire_message(InitialMessage(session.pending_prefix, ratchet_message))
    return serialize_wire_message(ratchet_message)


def encrypt_for_peer(store: SessionStore, peer_id: str, content_type: bytes, body: bytes) -> bytes:
    """Encrypt a message on the active session with `peer_id`."""
    return encrypt_for_session(select_active_session(store, peer_id), content_type, body)


# ---------------------------------------------------------------------------
# Receiving
# ---------------------------------------------------------------------------


def accept_initial_message_as_bob(
    store: SessionStore,
    identity: IdentityKeyPair,
    prekey_store: PrekeyStore,
    initial: InitialMessage,
    prefix_id: bytes,
    now: float,
) -> tuple[Session, DecryptionResult]:
    """Start a new session from an initial message that no existing session knows.

    A new unconfirmed session becomes active only if the peer has no
    confirmed active session: an unconfirmed session (possibly an
    impersonator's) never replaces a confirmed one.
    """
    peer_id = initial.prefix.alice_identity.user_id
    if _count_unconfirmed_sessions(store, peer_id) >= MAX_UNCONFIRMED_SESSIONS_PER_PEER:
        raise SessionError(f"too many unconfirmed sessions from {peer_id}")

    handshake = accept_handshake_as_bob(identity, prekey_store, initial.prefix)
    ratchet = init_ratchet_as_bob(
        handshake.session_key,
        handshake.transcript_hash,
        handshake.signed_prekey,
        initial.prefix.alice_identity.kem_public_key,
    )
    # Only a message that authenticates may create a session or consume prekeys.
    result = decrypt_message(ratchet, initial.message)
    consume_prekeys_after_success(prekey_store, initial.prefix)

    session = Session(
        session_id=handshake.transcript_hash,
        peer_id=peer_id,
        peer_identity=initial.prefix.alice_identity,
        ratchet=result.state,
        created_at=now,
        prefix_id=prefix_id,
    )
    _add_session(store, session)
    if not _has_confirmed_active_session(store, peer_id):
        store.active_session_ids[peer_id] = session.session_id
    return session, result


def _decrypt_with_peer_sessions(
    store: SessionStore, peer_id: str, message: RatchetMessage
) -> tuple[Session, DecryptionResult]:
    """Try the peer's open sessions (the active one first) until one decrypts the message.

    A normal message does not say which session it belongs to, so trial
    decryption is how we find out. Raises DecryptionError if none succeeds.
    """
    peer_sessions = store.sessions.get(peer_id, {})
    active_id = store.active_session_ids.get(peer_id)
    candidates = [s for s in peer_sessions.values() if s.status is not SessionStatus.FAILED]
    candidates.sort(key=lambda s: s.session_id != active_id)
    for session in candidates:
        try:
            return session, decrypt_message(session.ratchet, message)
        except PQSignalError:
            continue
    raise DecryptionError(f"no session with {peer_id} can decrypt this message")


def apply_confirmation_rules(
    store: SessionStore, session: Session, result: DecryptionResult
) -> None:
    """Update the session's status after a message decrypted successfully.

    Alice's side: any message from Bob proves he holds the session (only he
    could derive SK), so her session is confirmed.

    Bob's side:
    * Alice's first chain carries no tag; its messages stay unverified until
      confirmation (late ones are fine).
    * Alice's first chain after CT3 MUST carry a valid tag. Valid: the
      session is confirmed and becomes active. Missing or wrong on a message
      that decrypted: a protocol violation, the session is FAILED.
    """
    if session.ratchet.role is Role.ALICE:
        session.pending_prefix = None
        session.status = SessionStatus.CONFIRMED
        return

    if result.receiving_chain_number != ALICE_FIRST_CHAIN_AFTER_CT3:
        return
    try:
        verify_confirmation_tag(session.ratchet, result.header.confirmation_tag)
    except ConfirmationError:
        session.status = SessionStatus.FAILED
        raise
    if session.status is not SessionStatus.CONFIRMED:
        session.status = SessionStatus.CONFIRMED
        mark_retroactively_verified(session)
        store.active_session_ids[session.peer_id] = session.session_id


def _automatic_reply_due(session: Session, new_session: bool) -> bool:
    """Decide whether the client should send an empty control message right now."""
    ratchet = session.ratchet
    bob_needs_to_send_ct3 = new_session and AUTO_REPLY_ON_NEW_SESSION
    alice_needs_to_confirm = (
        AUTO_CONFIRM_ON_CT3
        and ratchet.role is Role.ALICE
        and ratchet.confirmation_key is not None
        and not session.confirmation_sent
    )
    healing_due = 0 < AUTO_HEAL_AFTER_RECEIVED <= session.received_since_last_send
    return bob_needs_to_send_ct3 or alice_needs_to_confirm or healing_due


def receive_message(
    store: SessionStore,
    identity: IdentityKeyPair,
    prekey_store: PrekeyStore,
    sender_id: str,
    data: bytes,
    now: float,
) -> ReceiveResult:
    """Process one message from the server. Raises a PQSignalError if it is rejected.

    Session state changes only after the message has decrypted.
    """
    wire_message = parse_wire_message(data)
    new_session = False

    if isinstance(wire_message, InitialMessage):
        if wire_message.prefix.alice_identity.user_id != sender_id:
            raise SessionError("prefix identity does not match the sender")
        prefix_id = compute_prefix_id(serialize_prefix(wire_message.prefix))
        known = store.prefix_index.get(prefix_id)
        if known is not None:
            # Alice repeated her prefix: use the session it already started.
            session = store.sessions[known[0]][known[1]]
            _require_usable(session)
            result = decrypt_message(session.ratchet, wire_message.message)
        else:
            session, result = accept_initial_message_as_bob(
                store, identity, prekey_store, wire_message, prefix_id, now
            )
            new_session = True
    else:
        session, result = _decrypt_with_peer_sessions(store, sender_id, wire_message)

    # Success: keep the updated ratchet state, then apply the confirmation rules.
    session.ratchet = result.state
    session.received_since_last_send += 1
    apply_confirmation_rules(store, session, result)
    if session.status is not SessionStatus.CONFIRMED:
        session.unconfirmed_message_count += 1
    check_confirmation_timeout(session, now)

    content_type, body = parse_plaintext(result.plaintext)
    message: ReceivedMessage | None = None
    if content_type == CONTENT_TYPE_TEXT:
        message = ReceivedMessage(
            body=body,
            received_at=now,
            chain_number=result.receiving_chain_number,
            # Bob's messages are always authentic (SS2); Alice's once confirmed.
            verified=(
                session.ratchet.role is Role.ALICE or session.status is SessionStatus.CONFIRMED
            ),
        )
        session.received_messages.append(message)

    return ReceiveResult(
        peer_id=session.peer_id,
        session=session,
        message=message,
        new_session=new_session,
        automatic_reply_due=_automatic_reply_due(session, new_session),
    )
