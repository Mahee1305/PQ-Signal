"""The "Under the hood" drawer: protocol events, explained in plain words.

The inspector never touches the protocol's internals and never changes them.
It reads what the protocol already returns (sessions, prefixes, headers) and
turns it into short, readable events. Secrets are never shown: derived keys
appear only as the first characters of their SHA-256 hash, which is enough to
see that two devices hold the same key and useless to anyone else.
"""

from dataclasses import dataclass, field

from pqsignal.constants import (
    FINGERPRINT_HEX_CHARACTERS,
    KEY_TYPE_PQ_LAST_RESORT_PREKEY,
    ML_KEM_768_CIPHERTEXT_SIZE,
    ML_KEM_1024_CIPHERTEXT_SIZE,
    TRANSCRIPT_HEX_CHARACTERS,
)
from pqsignal.handshake import compute_prefix_id
from pqsignal.messages import (
    InitialMessage,
    InitialPrefix,
    MessageHeader,
    parse_wire_message,
    serialize_header,
    serialize_prefix,
)
from pqsignal.primitives.kdf import sha256
from pqsignal.session import Session, SessionStatus, SessionStore

TAB_HANDSHAKE = "handshake"
TAB_RATCHET = "ratchet"
TAB_CONFIRMATION = "confirmation"
TONE_INFO = "info"
TONE_GOOD = "good"
TONE_WARNING = "warning"


@dataclass
class InspectorEvent:
    """One step shown in the drawer."""

    tab: str
    title: str
    lines: list[str]
    created_at: float
    tone: str = TONE_INFO


@dataclass
class PeerInspector:
    """Everything the drawer shows about one contact.

    `announced` remembers facts already reported (for example "CT3 sent in
    session X"), so each step appears exactly once.
    """

    events: list[InspectorEvent] = field(default_factory=list)
    announced: set[str] = field(default_factory=set)


def fingerprint(secret: bytes) -> str:
    """A short, safe-to-show fingerprint of a secret: the start of its SHA-256 hash."""
    return sha256(secret).hex()[:FINGERPRINT_HEX_CHARACTERS]


def short_transcript(transcript_hash: bytes) -> str:
    """The start of T. T hashes public values only, so showing it reveals nothing secret."""
    return transcript_hash.hex()[:TRANSCRIPT_HEX_CHARACTERS]


def _add(log: PeerInspector, event: InspectorEvent, once_key: str | None = None) -> None:
    """Add an event, or skip it if `once_key` was already announced."""
    if once_key is not None:
        if once_key in log.announced:
            return
        log.announced.add(once_key)
    log.events.append(event)


def _session_key(session: Session, fact: str) -> str:
    """A key naming one fact about one session."""
    return f"{session.session_id.hex()}:{fact}"


def _header_of(data: bytes) -> tuple[MessageHeader, InitialPrefix | None]:
    """The header (and prefix, if any) of an encoded wire message. All public data."""
    message = parse_wire_message(data)
    if isinstance(message, InitialMessage):
        return message.message.header, message.prefix
    return message.header, None


def find_session(store: SessionStore, sender_id: str, data: bytes) -> Session | None:
    """Find the session a received message belongs to, from its public parts only."""
    header, prefix = _header_of(data)
    if prefix is not None:
        known = store.prefix_index.get(compute_prefix_id(serialize_prefix(prefix)))
        if known is not None:
            return store.sessions[known[0]][known[1]]
    for session in store.sessions.get(sender_id, {}).values():
        if session.ratchet.peer_ratchet_public_key == header.ratchet_public_key:
            return session
    return None


# ---------------------------------------------------------------------------
# Handshake
# ---------------------------------------------------------------------------


def _prekey_lines(prefix: InitialPrefix) -> list[str]:
    """Which of Bob's prekeys the handshake used."""
    pq_kind = (
        "last-resort (reusable)"
        if prefix.pq_prekey_kind == KEY_TYPE_PQ_LAST_RESORT_PREKEY
        else "one-time"
    )
    one_time = "yes (DH4 included)" if prefix.one_time_prekey_id is not None else "none left"
    return [
        f"Signed prekey SPK #{prefix.signed_prekey_id}",
        f"One-time prekey OPK: {one_time}",
        f"Post-quantum prekey #{prefix.pq_prekey_id}: {pq_kind}",
    ]


def describe_alice_handshake(log: PeerInspector, session: Session, now: float) -> None:
    """The handshake as Alice ran it, read from her new session's prefix."""
    prefix = session.pending_prefix
    if prefix is None:
        return
    peer = session.peer_id
    dh_terms = [
        "DH1 = DH(IK_A, SPK_B): authenticates me (classical)",
        f"DH2 = DH(EK_A, IK_B): authenticates {peer} (classical)",
        "DH3 = DH(EK_A, SPK_B): forward secrecy",
    ]
    if prefix.one_time_prekey_id is not None:
        dh_terms.append("DH4 = DH(EK_A, OPK_B): extra forward secrecy")
    steps = [
        InspectorEvent(
            TAB_HANDSHAKE, f"Fetched {peer}'s prekey bundle", _prekey_lines(prefix), now
        ),
        InspectorEvent(
            TAB_HANDSHAKE,
            "Checked both halves of every prekey signature",
            [
                "SPK: Ed25519 ✓  ML-DSA-87 ✓",
                "PQ prekey: Ed25519 ✓  ML-DSA-87 ✓",
                "Both must verify: a quantum attacker can forge Ed25519 but not ML-DSA.",
                "A bundle without a PQ prekey would have been refused (no downgrade).",
            ],
            now,
            TONE_GOOD,
        ),
        InspectorEvent(
            TAB_HANDSHAKE,
            "Classical Diffie-Hellman terms",
            [*dh_terms, "A quantum attacker could compute all of these with Shor."],
            now,
        ),
        InspectorEvent(
            TAB_HANDSHAKE,
            "Post-quantum encapsulations (ML-KEM-1024)",
            [
                f"CT1 ({ML_KEM_1024_CIPHERTEXT_SIZE:,} B) to {peer}'s PQ prekey → SS1: "
                "secrecy against harvest-now-decrypt-later",
                f"CT2 ({ML_KEM_1024_CIPHERTEXT_SIZE:,} B) to {peer}'s identity key IKK → SS2: "
                f"only the real {peer} can derive the key",
            ],
            now,
            TONE_GOOD,
        ),
        InspectorEvent(
            TAB_HANDSHAKE,
            "Transcript hash and session key",
            [
                f"T = {short_transcript(session.session_id)}…  (same value on both devices)",
                "T covers versions, both identities, every prekey, EK, CT1 and CT2.",
                "SK = HKDF(F ‖ DH1 ‖ DH2 ‖ DH3 ‖ [DH4] ‖ SS1 ‖ SS2, info = label ‖ T)",
                "SK stays secret while even one input is unknown: Shor cannot get SS1 or SS2.",
            ],
            now,
        ),
    ]
    for step in steps:
        _add(log, step)


def describe_bob_handshake(log: PeerInspector, session: Session, data: bytes, now: float) -> None:
    """The handshake as Bob ran it, read from the prefix of Alice's first message."""
    _, prefix = _header_of(data)
    if prefix is None:
        return
    peer = session.peer_id
    steps = [
        InspectorEvent(
            TAB_HANDSHAKE,
            f"New session from {peer}",
            [*_prekey_lines(prefix), "Every prekey was looked up by ID in my own store."],
            now,
        ),
        InspectorEvent(
            TAB_HANDSHAKE,
            "Recomputed the session key",
            [
                "Recomputed DH1–DH4 from my side.",
                "SS1 = Decaps(my PQ prekey, CT1);  SS2 = Decaps(my identity key IKK, CT2)",
                f"T = {short_transcript(session.session_id)}…  (matches {peer}'s device)",
                "One-time prekeys deleted only after the message decrypted.",
            ],
            now,
            TONE_GOOD,
        ),
        InspectorEvent(
            TAB_HANDSHAKE,
            f"{peer} is not yet post-quantum authenticated",
            [
                "A KEM authenticates only the decapsulator, so this first message proves "
                f"nothing post-quantum about {peer}: it is shown as UNVERIFIED.",
                "My automatic reply will carry CT3 to fix that.",
            ],
            now,
            TONE_WARNING,
        ),
    ]
    for step in steps:
        _add(log, step)


# ---------------------------------------------------------------------------
# Ratchet and confirmation
# ---------------------------------------------------------------------------


def _chain_event(
    session: Session, header: MessageHeader, chain_number: int, direction: str, now: float
) -> InspectorEvent:
    """Describe a newly started chain."""
    kem = (
        f"ML-KEM-768 ciphertext {ML_KEM_768_CIPHERTEXT_SIZE:,} B (fresh post-quantum secret)"
        if header.kem_ciphertext is not None
        else "no ML-KEM ciphertext (first chain: protected by SK)"
    )
    lines = [
        f"Ratchet key {header.ratchet_public_key.hex()[:FINGERPRINT_HEX_CHARACTERS]}… (X25519)"
        " + a new ML-KEM-768 key",
        kem,
        f"Header size {len(serialize_header(header)):,} B",
        f"Root key on this device is now {fingerprint(session.ratchet.root_key)}",
    ]
    if header.identity_ciphertext is not None:
        lines.insert(2, f"CT3 {ML_KEM_1024_CIPHERTEXT_SIZE:,} B to the initiator's identity key")
    return InspectorEvent(TAB_RATCHET, f"Chain #{chain_number}: {direction}", lines, now)


def observe_sent(
    log: PeerInspector, session: Session, own_id: str, data: bytes, now: float
) -> None:
    """Record what a message we just sent shows about the protocol."""
    header, _ = _header_of(data)
    ratchet = session.ratchet
    _add(
        log,
        _chain_event(
            session, header, ratchet.sending_chain_count, f"{own_id} → {session.peer_id}", now
        ),
        once_key=_session_key(session, f"sent-chain:{header.ratchet_public_key.hex()}"),
    )
    if header.identity_ciphertext is not None:
        _add(
            log,
            InspectorEvent(
                TAB_CONFIRMATION,
                "My first reply carries CT3",
                [
                    f"(CT3, SS3) = ML-KEM-1024.Encaps({session.peer_id}'s identity key IKK)",
                    "SS3 is mixed into this very first chain: an impostor who knows SK",
                    "still cannot read anything I send.",
                    f"Confirmation key K_conf = {fingerprint(ratchet.confirmation_key or b'')}",
                ],
                now,
                TONE_GOOD,
            ),
            once_key=_session_key(session, "ct3-sent"),
        )
    if header.confirmation_tag is not None:
        _add(
            log,
            InspectorEvent(
                TAB_CONFIRMATION,
                "Sent my confirmation tag",
                [
                    "tag = HMAC-SHA-512(K_conf, label ‖ T ‖ CT3)",
                    "Only someone holding my ML-KEM identity key could compute it.",
                ],
                now,
                TONE_GOOD,
            ),
            once_key=_session_key(session, "tag-sent"),
        )


def observe_received(log: PeerInspector, session: Session, data: bytes, now: float) -> None:
    """Record what a message we just received shows about the protocol."""
    header, _ = _header_of(data)
    ratchet = session.ratchet
    if header.ratchet_public_key == ratchet.peer_ratchet_public_key:
        _add(
            log,
            _chain_event(
                session, header, ratchet.receiving_chain_count, f"{session.peer_id} → me", now
            ),
            once_key=_session_key(session, f"received-chain:{header.ratchet_public_key.hex()}"),
        )
    if header.identity_ciphertext is not None and ratchet.confirmation_key is not None:
        _add(
            log,
            InspectorEvent(
                TAB_CONFIRMATION,
                "Received CT3 and recovered SS3",
                [
                    "SS3 = ML-KEM-1024.Decaps(my identity key IKK, CT3)",
                    f"Confirmation key K_conf = {fingerprint(ratchet.confirmation_key)}"
                    "  (same on both devices)",
                    "My next chain will carry the confirmation tag.",
                ],
                now,
                TONE_GOOD,
            ),
            once_key=_session_key(session, "ct3-received"),
        )


def describe_status_change(
    log: PeerInspector, session: Session, previous: SessionStatus, now: float
) -> None:
    """Explain a change of a session's authentication status."""
    if session.status is previous:
        return
    if session.status is SessionStatus.CONFIRMED:
        lines = [f"{session.peer_id} proved they hold their ML-KEM identity key."]
        if session.ratchet.confirmation_key is not None:
            lines.append(f"K_conf = {fingerprint(session.ratchet.confirmation_key)}")
        lines.append("Every earlier message in this session is now verified (retroactively).")
        event = InspectorEvent(TAB_CONFIRMATION, "Session CONFIRMED", lines, now, TONE_GOOD)
    elif session.status is SessionStatus.TIMED_OUT:
        event = InspectorEvent(
            TAB_CONFIRMATION,
            "Confirmation never arrived: TIMED OUT",
            [
                "Whoever started this session never proved they hold the ML-KEM identity key.",
                "This may be an impersonation attempt. Compare safety numbers.",
            ],
            now,
            TONE_WARNING,
        )
    elif session.status is SessionStatus.FAILED:
        event = InspectorEvent(
            TAB_CONFIRMATION,
            "Confirmation FAILED: session closed",
            ["A message decrypted without a valid confirmation tag."],
            now,
            TONE_WARNING,
        )
    else:
        return
    _add(log, event)


def describe_rejected(log: PeerInspector, reason: str, now: float) -> None:
    """A message that failed to decrypt or verify. It changed nothing."""
    _add(
        log,
        InspectorEvent(
            TAB_CONFIRMATION,
            "Rejected a message",
            [reason, "A rejected message never changes any session state."],
            now,
            TONE_WARNING,
        ),
    )


def describe_identity_change(log: PeerInspector, peer: str, now: float) -> None:
    """Warn that a contact's identity keys differ from the ones seen before."""
    _add(
        log,
        InspectorEvent(
            TAB_CONFIRMATION,
            f"{peer}'s identity keys changed",
            ["Compare safety numbers before trusting this conversation."],
            now,
            TONE_WARNING,
        ),
    )
