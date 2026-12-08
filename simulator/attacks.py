"""The six attacks, each run against the classical protocol (PQ off) and PQ-Signal (PQ on).

Every attack uses the real protocol code. The attacker gets exactly what our
threat model allows: everything sent over the network, control of the server
(it can hand out fake bundles and inject or replay messages), the Shor
oracle for classical keys, and, in the state-theft mode, a copy of one
party's state. It never gets ML-KEM or ML-DSA private keys.

Outcomes:
    SUCCEEDED  the attacker reached its goal
    CONTAINED  the attacker got partway; the protocol limited the damage
    BLOCKED    the attack failed
"""

import copy
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from enum import Enum

from pqsignal.constants import (
    CLASSICAL_PROTOCOL_VERSION,
    CONFIRMATION_TIMEOUT_SECONDS,
    CONTENT_TYPE_CONTROL,
    CONTENT_TYPE_TEXT,
    KEY_TYPE_PQ_LAST_RESORT_PREKEY,
    KEY_TYPE_SIGNED_PREKEY,
    PROTOCOL_VERSION,
)
from pqsignal.encoding import decode_fields, encode_fields
from pqsignal.errors import PQSignalError
from pqsignal.handshake import accept_handshake_as_bob
from pqsignal.keys import (
    IdentityKeyPair,
    LastResortEntry,
    OneTimePrekey,
    PqPrekey,
    PqPrekeyPublic,
    PrekeyBundle,
    PrekeyStore,
    SignedPrekey,
    SignedPrekeyPublic,
    build_prekey_signature_message,
    current_last_resort_prekey,
    current_signed_prekey,
    generate_identity,
    new_prekey_store,
)
from pqsignal.messages import InitialMessage, parse_wire_message
from pqsignal.primitives import dh, kem, sig
from pqsignal.ratchet import decrypt_message, init_ratchet_as_bob
from pqsignal.session import (
    ReceiveResult,
    SessionStatus,
    SessionStore,
    check_all_confirmation_timeouts,
    encrypt_for_peer,
    encrypt_for_session,
    receive_message,
    select_active_session,
    start_session_as_alice,
)
from simulator import classical_variant as cv
from simulator.follower import ClassicalFollower, FollowerLockedOutError, PqFollower
from simulator.oracle import QuantumOracle, recording_classical_keys

SIMULATION_START = 1_700_000_000.0
CONVERSATION_TURNS = 6
MESSAGES_PER_TURN = 2
TURNS_BEFORE_THEFT = 2
SIGNED_PREKEY_ID = 1
VERSION_FIELD = 0
PREFIX_FIELD = 1
PREFIX_FIELD_COUNT = 9
WIRE_FIELD_COUNT = 3
MAX_AUTOMATIC_ROUNDS = 4


class Outcome(Enum):
    """How an attack ended."""

    SUCCEEDED = "attack succeeded"
    CONTAINED = "contained"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class AttackResult:
    """The result of one attack in one setting, ready for the results table."""

    mode: str
    pq_enabled: bool
    outcome: Outcome
    summary: str
    details: tuple[str, ...]


# ---------------------------------------------------------------------------
# PQ-Signal participants
# ---------------------------------------------------------------------------


@dataclass
class SimulatedUser:
    """A PQ-Signal user inside the simulation."""

    identity: IdentityKeyPair
    prekeys: PrekeyStore
    sessions: SessionStore = field(default_factory=SessionStore)

    @property
    def user_id(self) -> str:
        return self.identity.user_id


Transcript = list[tuple[str, str, bytes]]


def make_pq_user(user_id: str, with_one_time_prekeys: bool = True) -> SimulatedUser:
    """Create a user; without one-time prekeys, Bob's bundle uses his last-resort keys."""
    identity = generate_identity(user_id)
    count = 1 if with_one_time_prekeys else 0
    return SimulatedUser(identity, new_prekey_store(identity, SIMULATION_START, count, count))


def publish_bundle(user: SimulatedUser) -> PrekeyBundle:
    """The bundle the server would hand out (lowest one-time keys, else last resort)."""
    store = user.prekeys
    one_time = (
        store.one_time_prekeys[min(store.one_time_prekeys)].public
        if store.one_time_prekeys
        else None
    )
    pq_prekey = (
        store.pq_one_time_prekeys[min(store.pq_one_time_prekeys)].public
        if store.pq_one_time_prekeys
        else current_last_resort_prekey(store).public
    )
    return PrekeyBundle(
        user.identity.public, current_signed_prekey(store).public, one_time, pq_prekey
    )


def deliver(
    receiver: SimulatedUser, sender_id: str, data: bytes, now: float = SIMULATION_START
) -> ReceiveResult:
    """Hand one message to its recipient."""
    return receive_message(
        receiver.sessions, receiver.identity, receiver.prekeys, sender_id, data, now
    )


def converse(
    sender: SimulatedUser, receiver: SimulatedUser, text: bytes, transcript: Transcript
) -> None:
    """Send one text message and let the automatic replies it triggers play out."""
    data = encrypt_for_peer(sender.sessions, receiver.user_id, CONTENT_TYPE_TEXT, text)
    transcript.append((sender.user_id, receiver.user_id, data))
    result = deliver(receiver, sender.user_id, data)
    reply_from, reply_to = receiver, sender
    for _ in range(MAX_AUTOMATIC_ROUNDS):
        if not result.automatic_reply_due:
            return
        reply = encrypt_for_session(result.session, CONTENT_TYPE_CONTROL, b"")
        transcript.append((reply_from.user_id, reply_to.user_id, reply))
        result = deliver(reply_to, reply_from.user_id, reply)
        reply_from, reply_to = reply_to, reply_from


def run_pq_turns(
    alice: SimulatedUser, bob: SimulatedUser, first_turn: int, turns: int, transcript: Transcript
) -> None:
    """Alternate turns (Alice on even turns), each with a few text messages."""
    for turn in range(first_turn, first_turn + turns):
        sender, receiver = (alice, bob) if turn % 2 == 0 else (bob, alice)
        for index in range(MESSAGES_PER_TURN):
            converse(sender, receiver, f"turn {turn} message {index}".encode(), transcript)


def forge_bob_from_public_data(
    bundle: PrekeyBundle, oracle: QuantumOracle
) -> tuple[IdentityKeyPair, PrekeyStore]:
    """Everything a quantum attacker can rebuild of Bob's private keys from his bundle.

    Every X25519 and Ed25519 private key comes from the oracle. For the
    ML-KEM keys it has no oracle, so the best it can do is substitute
    decapsulation keys of its own behind Bob's real public keys.
    """
    if bundle.pq_prekey is None:
        raise PQSignalError("bundle has no PQ prekey")
    guessed_identity_kem = kem.generate_ml_kem_keypair(kem.ML_KEM_1024)
    guessed_pq_prekey = kem.generate_ml_kem_keypair(kem.ML_KEM_1024)
    identity = IdentityKeyPair(
        user_id=bundle.identity.user_id,
        dh=oracle.recover_x25519_keypair(bundle.identity.dh_public_key),
        signing=sig.HybridSigningKeyPair(
            ed25519=oracle.recover_ed25519_keypair(
                bundle.identity.signing_public_key.ed25519_public_key
            ),
            ml_dsa=sig.MlDsaKeyPair(b"", bundle.identity.signing_public_key.ml_dsa_public_key),
        ),
        kem=kem.MlKemKeyPair(
            guessed_identity_kem.decapsulation_key, bundle.identity.kem_public_key
        ),
    )
    signed = SignedPrekey(
        key_id=bundle.signed_prekey.key_id,
        keypair=oracle.recover_x25519_keypair(bundle.signed_prekey.public_key),
        signature=bundle.signed_prekey.signature,
        created_at=SIMULATION_START,
    )
    pq_prekey = PqPrekey(
        key_id=bundle.pq_prekey.key_id,
        kind=bundle.pq_prekey.kind,
        keypair=kem.MlKemKeyPair(guessed_pq_prekey.decapsulation_key, bundle.pq_prekey.public_key),
        signature=bundle.pq_prekey.signature,
        created_at=SIMULATION_START,
    )
    one_time = (
        {
            bundle.one_time_prekey.key_id: OneTimePrekey(
                bundle.one_time_prekey.key_id,
                oracle.recover_x25519_keypair(bundle.one_time_prekey.public_key),
            )
        }
        if bundle.one_time_prekey is not None
        else {}
    )
    is_last_resort = pq_prekey.kind == KEY_TYPE_PQ_LAST_RESORT_PREKEY
    store = PrekeyStore(
        signed_prekeys={signed.key_id: signed},
        current_signed_prekey_id=signed.key_id,
        one_time_prekeys=one_time,
        last_resort_prekeys=(
            {pq_prekey.key_id: LastResortEntry(pq_prekey)} if is_last_resort else {}
        ),
        current_last_resort_prekey_id=pq_prekey.key_id,
        pq_one_time_prekeys={} if is_last_resort else {pq_prekey.key_id: pq_prekey},
        next_key_id=0,
        last_rotation_at=SIMULATION_START,
    )
    return identity, store


def impostor_of(victim: IdentityKeyPair) -> IdentityKeyPair:
    """The victim's classical private keys (from Shor) with the attacker's own PQ keys.

    Its public identity is exactly the victim's, so the receiver sees the
    victim's real safety number.
    """
    attacker = generate_identity(victim.user_id)
    return IdentityKeyPair(
        user_id=victim.user_id,
        dh=victim.dh,
        signing=sig.HybridSigningKeyPair(
            ed25519=victim.signing.ed25519,
            ml_dsa=sig.MlDsaKeyPair(
                attacker.signing.ml_dsa.private_key, victim.signing.ml_dsa.public_key
            ),
        ),
        kem=kem.MlKemKeyPair(attacker.kem.decapsulation_key, victim.kem.encapsulation_key),
    )


def read_with_follower(
    observe: Callable[[str, str, bytes], bytes], transcript: Transcript
) -> tuple[int, int, list[bool]]:
    """Let a follower try every message in order. Returns (read, total, per-message results)."""
    results = []
    for sender, receiver, data in transcript:
        try:
            observe(sender, receiver, data)
            results.append(True)
        except (PQSignalError, FollowerLockedOutError):
            results.append(False)
    return sum(results), len(results), results


def try_to_read(attempt: Callable[[], bytes]) -> bytes | None:
    """Run an attacker's decryption attempt; None means it failed."""
    try:
        return attempt()
    except (PQSignalError, FollowerLockedOutError):
        return None


# ---------------------------------------------------------------------------
# Classical (PQ-off) participants
# ---------------------------------------------------------------------------


@dataclass
class ClassicalParty:
    """A classical user with keys and, once a session exists, a ratchet state."""

    identity: cv.ClassicalIdentity
    store: cv.ClassicalPrekeyStore
    bundle: cv.ClassicalBundle
    state: cv.ClassicalRatchetState | None = None


def make_classical_party(user_id: str, one_time_count: int = 1) -> ClassicalParty:
    """Create a classical user and the bundle the server would hand out."""
    identity = cv.generate_classical_identity(user_id)
    store, spk_id, spk_public, spk_signature, one_time = cv.generate_classical_prekeys(
        identity, SIGNED_PREKEY_ID, one_time_count
    )
    bundle = cv.ClassicalBundle(
        identity=identity.public,
        signed_prekey_id=spk_id,
        signed_prekey_public=spk_public,
        signed_prekey_signature=spk_signature,
        one_time_prekey_id=one_time[0][0] if one_time else None,
        one_time_prekey_public=one_time[0][1] if one_time else None,
    )
    return ClassicalParty(identity, store, bundle)


def classical_session(
    alice: ClassicalParty, bob: ClassicalParty, transcript: Transcript
) -> cv.ClassicalPrefix:
    """Run X3DH and Alice's first message; both parties end up with ratchet states."""
    result = cv.start_classical_handshake(alice.identity, bob.bundle)
    alice.state = cv.init_classical_ratchet_as_alice(result)
    first = cv.classical_encrypt(alice.state, b"hello bob")
    transcript.append(("alice", "bob", first))
    bob_result, signed = cv.accept_classical_handshake(bob.identity, bob.store, result.prefix)
    bob.state, _ = cv.classical_decrypt(cv.init_classical_ratchet_as_bob(bob_result, signed), first)
    cv.delete_used_classical_prekey(bob.store, result.prefix)
    return result.prefix


def run_classical_turns(
    alice: ClassicalParty, bob: ClassicalParty, first_turn: int, turns: int, transcript: Transcript
) -> None:
    """Alternate classical turns, decrypting every message at its recipient."""
    for turn in range(first_turn, first_turn + turns):
        sender, receiver, names = (
            (alice, bob, ("alice", "bob")) if turn % 2 == 0 else (bob, alice, ("bob", "alice"))
        )
        for index in range(MESSAGES_PER_TURN):
            if sender.state is None or receiver.state is None:
                raise PQSignalError("session not established")
            data = cv.classical_encrypt(sender.state, f"turn {turn} message {index}".encode())
            transcript.append((names[0], names[1], data))
            receiver.state, _ = cv.classical_decrypt(receiver.state, data)


# ---------------------------------------------------------------------------
# 1. Harvest now, decrypt later
# ---------------------------------------------------------------------------


def run_hndl_attack(pq_enabled: bool) -> AttackResult:
    """Record a whole conversation, then use the oracle on every recorded public key."""
    return _hndl_with_pq() if pq_enabled else _hndl_without_pq()


def _hndl_without_pq() -> AttackResult:
    """Against the classical protocol."""
    transcript: Transcript = []
    with recording_classical_keys() as oracle:
        alice, bob = make_classical_party("alice"), make_classical_party("bob")
        prefix = classical_session(alice, bob, transcript)
        run_classical_turns(alice, bob, 1, CONVERSATION_TURNS, transcript)
    # Years later: Shor recovers Bob's private keys from his published bundle.
    bundle = bob.bundle
    forged_bob = cv.ClassicalIdentity(
        "bob",
        oracle.recover_x25519_keypair(bundle.identity.dh_public_key),
        oracle.recover_ed25519_keypair(bundle.identity.signing_public_key),
    )
    forged_store = cv.ClassicalPrekeyStore(
        signed_prekeys={
            bundle.signed_prekey_id: oracle.recover_x25519_keypair(bundle.signed_prekey_public)
        },
        one_time_prekeys=(
            {
                bundle.one_time_prekey_id: oracle.recover_x25519_keypair(
                    bundle.one_time_prekey_public
                )
            }
            if bundle.one_time_prekey_id is not None and bundle.one_time_prekey_public is not None
            else {}
        ),
    )
    recovered, _ = cv.accept_classical_handshake(forged_bob, forged_store, prefix)
    follower = ClassicalFollower.from_session_key(
        oracle, recovered.transcript_hash, recovered.session_key, bundle.signed_prekey_public
    )
    read, _, _ = read_with_follower(follower.observe, transcript)
    return AttackResult(
        "harvest-now-decrypt-later",
        False,
        Outcome.SUCCEEDED if read == len(transcript) else Outcome.CONTAINED,
        f"decrypted {read} of {len(transcript)} recorded messages",
        (
            "recovered every X25519 private key with the oracle",
            "recomputed DH1-DH4 and the session key, then followed every ratchet step",
        ),
    )


def _hndl_with_pq() -> AttackResult:
    """Against PQ-Signal."""
    transcript: Transcript = []
    with recording_classical_keys() as oracle:
        alice, bob = make_pq_user("alice"), make_pq_user("bob")
        bundle = publish_bundle(bob)
        start_session_as_alice(alice.sessions, alice.identity, bundle, SIMULATION_START)
        run_pq_turns(alice, bob, 0, CONVERSATION_TURNS, transcript)
    initial = parse_wire_message(transcript[0][2])
    if not isinstance(initial, InitialMessage):
        raise PQSignalError("the first recorded message should carry the handshake prefix")
    forged_identity, forged_store = forge_bob_from_public_data(bundle, oracle)

    def decrypt_first_message() -> bytes:
        handshake = accept_handshake_as_bob(forged_identity, forged_store, initial.prefix)
        ratchet = init_ratchet_as_bob(
            handshake.session_key,
            handshake.transcript_hash,
            handshake.signed_prekey,
            initial.prefix.alice_identity.kem_public_key,
        )
        return decrypt_message(ratchet, initial.message).plaintext

    first_read = try_to_read(decrypt_first_message)
    return AttackResult(
        "harvest-now-decrypt-later",
        True,
        Outcome.BLOCKED if first_read is None else Outcome.SUCCEEDED,
        f"decrypted {0 if first_read is None else 1} of {len(transcript)} recorded messages",
        (
            "recovered every X25519 private key and recomputed DH1-DH4",
            "could not recover SS1 or SS2 (ML-KEM): the session key stays secret",
            "every later key depends on the session key, so nothing can be read",
        ),
    )


# ---------------------------------------------------------------------------
# 2. Impersonating Bob
# ---------------------------------------------------------------------------


def run_impersonate_bob_attack(pq_enabled: bool) -> AttackResult:
    """The server hands Alice prekeys the attacker made, with forged signatures."""
    return _impersonate_bob_with_pq() if pq_enabled else _impersonate_bob_without_pq()


def _impersonate_bob_without_pq() -> AttackResult:
    """Against the classical protocol."""
    with recording_classical_keys() as oracle:
        alice, bob = make_classical_party("alice"), make_classical_party("bob")
    attacker_signed, attacker_one_time = (
        dh.generate_x25519_keypair(),
        dh.generate_x25519_keypair(),
    )
    bob_signing = oracle.recover_ed25519_keypair(bob.bundle.identity.signing_public_key)
    forged_signature = sig.ed25519_sign(
        bob_signing.private_key,
        cv.classical_prekey_signature_message(
            bob_signing.public_key, SIGNED_PREKEY_ID, attacker_signed.public_key
        ),
    )
    forged_bundle = replace(
        bob.bundle,
        signed_prekey_public=attacker_signed.public_key,
        signed_prekey_signature=forged_signature,
        one_time_prekey_public=attacker_one_time.public_key,
    )
    result = cv.start_classical_handshake(alice.identity, forged_bundle)
    alice_state = cv.init_classical_ratchet_as_alice(result)
    secret = cv.classical_encrypt(alice_state, b"my bank PIN is 4242")
    # The attacker plays Bob with Bob's identity key (oracle) and its own prekeys.
    fake_bob = cv.ClassicalIdentity(
        "bob", oracle.recover_x25519_keypair(bob.bundle.identity.dh_public_key), bob_signing
    )
    fake_store = cv.ClassicalPrekeyStore(
        signed_prekeys={SIGNED_PREKEY_ID: attacker_signed},
        one_time_prekeys={bob.bundle.one_time_prekey_id or 0: attacker_one_time},
    )
    fake_result, signed = cv.accept_classical_handshake(fake_bob, fake_store, result.prefix)
    _, plaintext = cv.classical_decrypt(
        cv.init_classical_ratchet_as_bob(fake_result, signed), secret
    )
    return AttackResult(
        "impersonate-bob",
        False,
        Outcome.SUCCEEDED,
        f"Alice accepted forged prekeys; attacker read: {plaintext.decode()!r}",
        ("forged Bob's Ed25519 prekey signature with the oracle",),
    )


def _impersonate_bob_with_pq() -> AttackResult:
    """Against PQ-Signal."""
    with recording_classical_keys() as oracle:
        alice, bob = make_pq_user("alice"), make_pq_user("bob")
    genuine = publish_bundle(bob)
    if genuine.pq_prekey is None:
        raise PQSignalError("Bob's bundle should contain a PQ prekey")
    details = []

    # Attempt 1: substitute prekeys. Ed25519 can be forged; ML-DSA cannot.
    attacker = generate_identity("attacker")
    attacker_signed = dh.generate_x25519_keypair()
    attacker_pq = kem.generate_ml_kem_keypair(kem.ML_KEM_1024)
    bob_ed25519 = oracle.recover_ed25519_keypair(
        genuine.identity.signing_public_key.ed25519_public_key
    )

    def forge(key_type: bytes, key_id: int, public_key: bytes) -> sig.HybridSignature:
        message = build_prekey_signature_message(
            genuine.identity.signing_public_key, key_type, key_id, public_key
        )
        return sig.HybridSignature(
            ed25519_signature=sig.ed25519_sign(bob_ed25519.private_key, message),  # forged via Shor
            ml_dsa_signature=sig.ml_dsa_87_sign(
                attacker.signing.ml_dsa.private_key, message
            ),  # not Bob's
        )

    forged_bundle = replace(
        genuine,
        signed_prekey=SignedPrekeyPublic(
            genuine.signed_prekey.key_id,
            attacker_signed.public_key,
            forge(KEY_TYPE_SIGNED_PREKEY, genuine.signed_prekey.key_id, attacker_signed.public_key),
        ),
        pq_prekey=PqPrekeyPublic(
            genuine.pq_prekey.key_id,
            genuine.pq_prekey.kind,
            attacker_pq.encapsulation_key,
            forge(genuine.pq_prekey.kind, genuine.pq_prekey.key_id, attacker_pq.encapsulation_key),
        ),
    )
    try:
        start_session_as_alice(alice.sessions, alice.identity, forged_bundle, SIMULATION_START)
        details.append("Alice accepted the forged prekeys")
        substituted = True
    except PQSignalError as error:
        details.append(f"forged prekeys refused by Alice: {type(error).__name__} ({error})")
        substituted = False

    # Attempt 2: pass on the genuine bundle and try to read Alice's message anyway.
    start_session_as_alice(alice.sessions, alice.identity, genuine, SIMULATION_START)
    secret = encrypt_for_peer(alice.sessions, "bob", CONTENT_TYPE_TEXT, b"my bank PIN is 4242")
    forged_identity, forged_store = forge_bob_from_public_data(genuine, oracle)
    initial = parse_wire_message(secret)
    if not isinstance(initial, InitialMessage):
        raise PQSignalError("Alice's first message should carry the prefix")

    def read_as_fake_bob() -> bytes:
        handshake = accept_handshake_as_bob(forged_identity, forged_store, initial.prefix)
        ratchet = init_ratchet_as_bob(
            handshake.session_key,
            handshake.transcript_hash,
            handshake.signed_prekey,
            initial.prefix.alice_identity.kem_public_key,
        )
        return decrypt_message(ratchet, initial.message).plaintext

    read = try_to_read(read_as_fake_bob)
    details.append(
        "with the genuine bundle the attacker cannot read Alice's message: it lacks SS2 (IKK_B)"
        if read is None
        else "attacker read Alice's message"
    )
    succeeded = substituted or read is not None
    return AttackResult(
        "impersonate-bob",
        True,
        Outcome.SUCCEEDED if succeeded else Outcome.BLOCKED,
        (
            "forged prekeys rejected; Alice's messages unreadable without Bob's ML-KEM key"
            if not succeeded
            else "attack succeeded"
        ),
        tuple(details),
    )


# ---------------------------------------------------------------------------
# 3. Impersonating Alice
# ---------------------------------------------------------------------------


def run_impersonate_alice_attack(pq_enabled: bool) -> AttackResult:
    """The attacker uses Alice's classical keys (from the oracle) to start a session as her."""
    return _impersonate_alice_with_pq() if pq_enabled else _impersonate_alice_without_pq()


def _impersonate_alice_without_pq() -> AttackResult:
    """Against the classical protocol."""
    with recording_classical_keys() as oracle:
        alice, bob = make_classical_party("alice"), make_classical_party("bob")
    fake_alice = cv.ClassicalIdentity(
        "alice",
        oracle.recover_x25519_keypair(alice.identity.public.dh_public_key),
        oracle.recover_ed25519_keypair(alice.identity.public.signing_public_key),
    )
    result = cv.start_classical_handshake(fake_alice, bob.bundle)
    attacker_state = cv.init_classical_ratchet_as_alice(result)
    forged = cv.classical_encrypt(attacker_state, b"Bob, it's Alice. Send me the report.")
    bob_result, signed = cv.accept_classical_handshake(bob.identity, bob.store, result.prefix)
    bob_state, accepted = cv.classical_decrypt(
        cv.init_classical_ratchet_as_bob(bob_result, signed), forged
    )
    reply = cv.classical_encrypt(bob_state, b"Here is the confidential report.")
    _, stolen_reply = cv.classical_decrypt(attacker_state, reply)
    return AttackResult(
        "impersonate-alice",
        False,
        Outcome.SUCCEEDED,
        f"Bob accepted {accepted.decode()!r} as Alice's; attacker read his reply",
        (f"attacker read: {stolen_reply.decode()!r}", "Bob has no way to notice"),
    )


def _impersonate_alice_with_pq() -> AttackResult:
    """Against PQ-Signal."""
    with recording_classical_keys():
        alice, bob = make_pq_user("alice"), make_pq_user("bob")
    impostor = SimulatedUser(impostor_of(alice.identity), alice.prekeys)
    start_session_as_alice(
        impostor.sessions, impostor.identity, publish_bundle(bob), SIMULATION_START
    )
    forged = encrypt_for_peer(
        impostor.sessions, "bob", CONTENT_TYPE_TEXT, b"Bob, it's Alice. Send me the report."
    )
    result = deliver(bob, "alice", forged)
    badge = "verified" if result.message is not None and result.message.verified else "UNVERIFIED"
    reply = encrypt_for_session(
        result.session, CONTENT_TYPE_TEXT, b"Here is the confidential report."
    )
    stolen_reply = try_to_read(lambda: deliver(impostor, "bob", reply).session.peer_id.encode())
    check_all_confirmation_timeouts(bob.sessions, SIMULATION_START + CONFIRMATION_TIMEOUT_SECONDS)
    status = select_active_session(bob.sessions, "alice").status
    contained = stolen_reply is None and badge == "UNVERIFIED" and status is SessionStatus.TIMED_OUT
    return AttackResult(
        "impersonate-alice",
        True,
        Outcome.CONTAINED if contained else Outcome.SUCCEEDED,
        "forged first message shown as UNVERIFIED; reply unreadable; session timed out",
        (
            f"Bob showed the forged message as [{badge}]",
            (
                "the attacker cannot read Bob's reply: it needs SS3 (Alice's ML-KEM identity key)"
                if stolen_reply is None
                else "the attacker read Bob's reply"
            ),
            f"after the timeout Bob's session is {status.value}: the impersonation warning",
        ),
    )


# ---------------------------------------------------------------------------
# 4. State theft and post-compromise security
# ---------------------------------------------------------------------------


def run_state_theft_attack(pq_enabled: bool) -> AttackResult:
    """Copy Bob's complete state mid-conversation, then follow passively with the oracle."""
    return _state_theft_with_pq() if pq_enabled else _state_theft_without_pq()


def _state_theft_without_pq() -> AttackResult:
    """Against the classical protocol."""
    before: Transcript = []
    after: Transcript = []
    with recording_classical_keys() as oracle:
        alice, bob = make_classical_party("alice"), make_classical_party("bob")
        classical_session(alice, bob, before)
        run_classical_turns(alice, bob, 1, TURNS_BEFORE_THEFT, before)
        if bob.state is None:
            raise PQSignalError("session not established")
        classical_follower = ClassicalFollower.from_stolen_state(
            oracle, copy.deepcopy(bob.state), "bob", "alice"
        )
        run_classical_turns(alice, bob, 1 + TURNS_BEFORE_THEFT, CONVERSATION_TURNS, after)
    read, total, _ = read_with_follower(classical_follower.observe, after)
    return AttackResult(
        "state-theft",
        False,
        Outcome.SUCCEEDED,
        f"after stealing Bob's state the attacker read {read} of {total} later messages",
        ("the oracle recovers every new ratchet private key, so the session never heals",),
    )


def _state_theft_with_pq() -> AttackResult:
    """Against PQ-Signal."""
    before: Transcript = []
    after: Transcript = []
    with recording_classical_keys() as oracle:
        alice, bob = make_pq_user("alice"), make_pq_user("bob")
        start_session_as_alice(
            alice.sessions, alice.identity, publish_bundle(bob), SIMULATION_START
        )
        run_pq_turns(alice, bob, 0, TURNS_BEFORE_THEFT, before)
        stolen = copy.deepcopy(select_active_session(bob.sessions, "alice").ratchet)
        pq_follower = PqFollower.from_stolen_state(oracle, stolen, "bob", "alice")
        run_pq_turns(alice, bob, TURNS_BEFORE_THEFT, CONVERSATION_TURNS, after)
    read, total, results = read_with_follower(pq_follower.observe, after)
    first_locked = results.index(False) if False in results else total
    healed = all(not item for item in results[first_locked:])
    return AttackResult(
        "state-theft",
        True,
        Outcome.CONTAINED if healed and read < total else Outcome.SUCCEEDED,
        f"attacker read {read} of {total} later messages, then was locked out for good",
        (
            "readable: chains encapsulated to ML-KEM keys that were in the stolen state",
            "locked out once each side made a ratchet key after the theft (one round trip)",
            f"messages read before healing: {first_locked}",
        ),
    )


# ---------------------------------------------------------------------------
# 5. Replaying an initial message
# ---------------------------------------------------------------------------


def run_replay_attack(pq_enabled: bool) -> AttackResult:
    """Resend a recorded first message (when Bob has no one-time prekeys left)."""
    return _replay_with_pq() if pq_enabled else _replay_without_pq()


def _replay_without_pq() -> AttackResult:
    """Against the classical protocol."""
    alice, bob = make_classical_party("alice"), make_classical_party("bob", one_time_count=0)
    result = cv.start_classical_handshake(alice.identity, bob.bundle)
    first = cv.build_classical_initial_message(
        result.prefix,
        cv.classical_encrypt(cv.init_classical_ratchet_as_alice(result), b"transfer 100 euros"),
    )
    accepted = 0
    for _ in range(2):  # the original, then the replay
        _, prefix, message = cv.split_classical_initial_message(first)
        bob_result, signed = cv.accept_classical_handshake(bob.identity, bob.store, prefix)
        cv.classical_decrypt(cv.init_classical_ratchet_as_bob(bob_result, signed), message)
        accepted += 1
    return AttackResult(
        "replay",
        False,
        Outcome.SUCCEEDED,
        f"Bob accepted the same first message {accepted} times",
        ("without a one-time prekey, X3DH cannot tell a replay from a new session",),
    )


def _replay_with_pq() -> AttackResult:
    """Against PQ-Signal."""
    alice, bob = make_pq_user("alice"), make_pq_user("bob", with_one_time_prekeys=False)
    start_session_as_alice(alice.sessions, alice.identity, publish_bundle(bob), SIMULATION_START)
    first = encrypt_for_peer(alice.sessions, "bob", CONTENT_TYPE_TEXT, b"transfer 100 euros")
    deliver(bob, "alice", first)
    details = []
    for label, store in (
        ("to Bob's live session", bob.sessions),
        ("after Bob lost the session", SessionStore()),
    ):
        replayed = SimulatedUser(bob.identity, bob.prekeys, store)
        try:
            deliver(replayed, "alice", first)
            details.append(f"replay {label}: ACCEPTED")
        except PQSignalError as error:
            details.append(f"replay {label}: rejected ({type(error).__name__})")
    blocked = all("rejected" in detail for detail in details)
    return AttackResult(
        "replay",
        True,
        Outcome.BLOCKED if blocked else Outcome.SUCCEEDED,
        "replays rejected (duplicate message number; last-resort replay table)",
        tuple(details),
    )


# ---------------------------------------------------------------------------
# 6. Downgrade
# ---------------------------------------------------------------------------


def run_downgrade_attack(pq_enabled: bool) -> AttackResult:
    """Strip the post-quantum parts, hoping the parties fall back to classical crypto."""
    return _downgrade_with_pq() if pq_enabled else _downgrade_without_pq()


def _downgrade_without_pq() -> AttackResult:
    """Against the classical protocol."""
    alice, bob = make_classical_party("alice"), make_classical_party("bob")
    transcript: Transcript = []
    classical_session(alice, bob, transcript)
    return AttackResult(
        "downgrade",
        False,
        Outcome.SUCCEEDED,
        "the session runs with no post-quantum protection at all",
        ("a classical-only protocol has nothing to downgrade from",),
    )


def _downgrade_with_pq() -> AttackResult:
    """Against PQ-Signal."""
    alice, bob = make_pq_user("alice"), make_pq_user("bob")
    details = []
    try:
        start_session_as_alice(
            alice.sessions,
            alice.identity,
            replace(publish_bundle(bob), pq_prekey=None),
            SIMULATION_START,
        )
        details.append("bundle without a PQ prekey: ACCEPTED")
    except PQSignalError as error:
        details.append(f"bundle without a PQ prekey: refused ({type(error).__name__})")

    start_session_as_alice(alice.sessions, alice.identity, publish_bundle(bob), SIMULATION_START)
    genuine = encrypt_for_peer(alice.sessions, "bob", CONTENT_TYPE_TEXT, b"hello")
    wire_fields = decode_fields(genuine, WIRE_FIELD_COUNT)
    prefix_fields = decode_fields(wire_fields[PREFIX_FIELD], PREFIX_FIELD_COUNT)
    if prefix_fields[VERSION_FIELD] != PROTOCOL_VERSION:
        raise PQSignalError("unexpected prefix layout")
    prefix_fields[VERSION_FIELD] = CLASSICAL_PROTOCOL_VERSION
    wire_fields[PREFIX_FIELD] = encode_fields(prefix_fields)
    try:
        deliver(bob, "alice", encode_fields(wire_fields))
        details.append("message relabelled with the classical version: ACCEPTED")
    except PQSignalError as error:
        details.append(
            f"message relabelled with the classical version: refused ({type(error).__name__})"
        )
    blocked = all("refused" in detail for detail in details)
    return AttackResult(
        "downgrade",
        True,
        Outcome.BLOCKED if blocked else Outcome.SUCCEEDED,
        "no fallback to classical: both downgrade attempts refused",
        tuple(details),
    )


ATTACKS: dict[str, Callable[[bool], AttackResult]] = {
    "hndl": run_hndl_attack,
    "impersonate-bob": run_impersonate_bob_attack,
    "impersonate-alice": run_impersonate_alice_attack,
    "state-theft": run_state_theft_attack,
    "replay": run_replay_attack,
    "downgrade": run_downgrade_attack,
}
