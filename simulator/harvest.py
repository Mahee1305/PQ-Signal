"""Harvest now, decrypt later, one message at a time (for the "Run Shor" screen).

A conversation is recorded twice, once with the classical protocol and once
with PQ-Signal, while the Shor oracle records every classical key pair.
Later, the attacker tries to read any single recorded message using only
what it has: the recorded traffic, the published bundle, and the oracle.

* Classical: the oracle recovers Bob's private keys from his bundle, so the
  attacker recomputes the session key and follows every ratchet step.
* PQ-Signal: the oracle recovers the same classical keys, but the session
  key also needs SS1 and SS2 (ML-KEM), which Shor cannot recover. Nothing
  can be read.
"""

from dataclasses import dataclass

from pqsignal.constants import CONTENT_TYPE_CONTROL, CONTENT_TYPE_TEXT
from pqsignal.errors import PQSignalError
from pqsignal.handshake import accept_handshake_as_bob
from pqsignal.keys import IdentityKeyPair, IdentityPublicKeys, PrekeyBundle, generate_identity
from pqsignal.messages import InitialMessage, parse_plaintext, parse_wire_message
from pqsignal.primitives import kem, sig
from pqsignal.ratchet import decrypt_message, init_ratchet_as_bob
from pqsignal.session import encrypt_for_peer, encrypt_for_session, start_session_as_alice
from simulator import classical_variant as cv
from simulator.attacks import (
    ClassicalParty,
    deliver,
    forge_bob_from_public_data,
    make_classical_party,
    make_pq_user,
    publish_bundle,
)
from simulator.follower import ClassicalFollower, FollowerLockedOutError
from simulator.oracle import QuantumOracle, recording_classical_keys

ALICE = "alice"
BOB = "bob"
MAX_AUTOMATIC_ROUNDS = 4


@dataclass(frozen=True)
class RecordedMessage:
    """One message as an eavesdropper recorded it: who to whom, and the bytes."""

    sender: str
    receiver: str
    data: bytes
    automatic: bool


@dataclass(frozen=True)
class Recording:
    """A recorded conversation and everything the attacker kept with it."""

    pq_enabled: bool
    messages: list[RecordedMessage]
    oracle: QuantumOracle
    pq_bundle: PrekeyBundle | None
    classical_bob: ClassicalParty | None
    classical_prefix: cv.ClassicalPrefix | None


@dataclass(frozen=True)
class BreakResult:
    """What the attacker got from one recorded message."""

    readable: bool
    plaintext: str | None
    explanation: list[str]


def _check_script(lines: list[tuple[str, str]]) -> None:
    """A conversation must start with Alice and use only Alice and Bob."""
    if not lines or lines[0][0] != ALICE:
        raise ValueError("the conversation must start with a message from alice")
    if any(speaker not in (ALICE, BOB) for speaker, _ in lines):
        raise ValueError("speakers must be alice or bob")


def record_conversation(lines: list[tuple[str, str]], pq_enabled: bool) -> Recording:
    """Run a conversation between Alice and Bob and record what the network carries."""
    _check_script(lines)
    if pq_enabled:
        return _record_pq(lines)
    return _record_classical(lines)


def _record_pq(lines: list[tuple[str, str]]) -> Recording:
    """PQ-Signal: every message, automatic replies included, as it travels."""
    recorded: list[RecordedMessage] = []
    with recording_classical_keys() as oracle:
        users = {ALICE: make_pq_user(ALICE), BOB: make_pq_user(BOB)}
        bundle = publish_bundle(users[BOB])
        start_session_as_alice(users[ALICE].sessions, users[ALICE].identity, bundle, 0.0)
        for speaker, text in lines:
            listener = BOB if speaker == ALICE else ALICE
            data = encrypt_for_peer(
                users[speaker].sessions, listener, CONTENT_TYPE_TEXT, text.encode()
            )
            recorded.append(RecordedMessage(speaker, listener, data, automatic=False))
            result = deliver(users[listener], speaker, data)
            sender, receiver = listener, speaker
            for _ in range(MAX_AUTOMATIC_ROUNDS):
                if not result.automatic_reply_due:
                    break
                reply = encrypt_for_session(result.session, CONTENT_TYPE_CONTROL, b"")
                recorded.append(RecordedMessage(sender, receiver, reply, automatic=True))
                result = deliver(users[receiver], sender, reply)
                sender, receiver = receiver, sender
    return Recording(True, recorded, oracle, bundle, None, None)


def _record_classical(lines: list[tuple[str, str]]) -> Recording:
    """The classical protocol: X3DH, then the Double Ratchet."""
    recorded: list[RecordedMessage] = []
    with recording_classical_keys() as oracle:
        parties = {ALICE: make_classical_party(ALICE), BOB: make_classical_party(BOB)}
        handshake = cv.start_classical_handshake(parties[ALICE].identity, parties[BOB].bundle)
        parties[ALICE].state = cv.init_classical_ratchet_as_alice(handshake)
        for speaker, text in lines:
            listener = BOB if speaker == ALICE else ALICE
            sender_state = parties[speaker].state
            if sender_state is None:
                raise ValueError("bob cannot write before the session exists")
            data = cv.classical_encrypt(sender_state, text.encode())
            # The first message travels with the handshake prefix, as on a real network.
            wire = (
                cv.build_classical_initial_message(handshake.prefix, data) if not recorded else data
            )
            recorded.append(RecordedMessage(speaker, listener, wire, automatic=False))
            if parties[listener].state is None:
                bob_result, signed = cv.accept_classical_handshake(
                    parties[BOB].identity, parties[BOB].store, handshake.prefix
                )
                parties[listener].state = cv.init_classical_ratchet_as_bob(bob_result, signed)
            listener_state = parties[listener].state
            if listener_state is None:
                raise ValueError("the listener has no session")
            parties[listener].state, _ = cv.classical_decrypt(listener_state, data)
    return Recording(False, recorded, oracle, None, parties[BOB], handshake.prefix)


def break_message(recording: Recording, index: int) -> BreakResult:
    """Use Shor (the oracle) on the recording and try to read message number `index`."""
    if not 0 <= index < len(recording.messages):
        raise ValueError("no such recorded message")
    if recording.pq_enabled:
        return _break_pq(recording, index)
    return _break_classical(recording, index)


def _break_classical(recording: Recording, index: int) -> BreakResult:
    """Recover Bob's keys from his bundle, recompute SK, follow the ratchet to `index`."""
    if recording.classical_bob is None or recording.classical_prefix is None:
        raise ValueError("not a classical recording")
    oracle, bundle = recording.oracle, recording.classical_bob.bundle
    forged_bob = cv.ClassicalIdentity(
        BOB,
        oracle.recover_x25519_keypair(bundle.identity.dh_public_key),
        oracle.recover_ed25519_keypair(bundle.identity.signing_public_key),
    )
    one_time = (
        {bundle.one_time_prekey_id: oracle.recover_x25519_keypair(bundle.one_time_prekey_public)}
        if bundle.one_time_prekey_id is not None and bundle.one_time_prekey_public is not None
        else {}
    )
    forged_store = cv.ClassicalPrekeyStore(
        signed_prekeys={
            bundle.signed_prekey_id: oracle.recover_x25519_keypair(bundle.signed_prekey_public)
        },
        one_time_prekeys=one_time,
    )
    recovered, _ = cv.accept_classical_handshake(
        forged_bob, forged_store, recording.classical_prefix
    )
    follower = ClassicalFollower.from_session_key(
        oracle, recovered.transcript_hash, recovered.session_key, bundle.signed_prekey_public
    )
    plaintext = b""
    for position, message in enumerate(recording.messages[: index + 1]):
        ratchet_message = (
            cv.split_classical_initial_message(message.data)[2] if position == 0 else message.data
        )
        plaintext = follower.observe(message.sender, message.receiver, ratchet_message)
    return BreakResult(
        readable=True,
        plaintext=plaintext.decode(errors="replace"),
        explanation=[
            "Shor recovered Bob's private identity key, signed prekey and one-time prekey "
            "from his published bundle.",
            "With them the attacker recomputed DH1–DH4 and the session key.",
            "Shor also recovered every ratchet key from the headers, so the attacker "
            "followed every ratchet step up to this message.",
        ],
    )


def _break_pq(recording: Recording, index: int) -> BreakResult:
    """Try the same attack on PQ-Signal: the classical keys fall, ML-KEM does not."""
    if recording.pq_bundle is None:
        raise ValueError("not a PQ-Signal recording")
    first = parse_wire_message(recording.messages[0].data)
    if not isinstance(first, InitialMessage):
        raise ValueError("the first recorded message should carry the handshake prefix")
    identity, store = forge_bob_from_public_data(recording.pq_bundle, recording.oracle)
    try:
        handshake = accept_handshake_as_bob(identity, store, first.prefix)
        ratchet = init_ratchet_as_bob(
            handshake.session_key,
            handshake.transcript_hash,
            handshake.signed_prekey,
            first.prefix.alice_identity.kem_public_key,
        )
        result = decrypt_message(ratchet, first.message)
    except (PQSignalError, FollowerLockedOutError):
        return BreakResult(
            readable=False,
            plaintext=None,
            explanation=[
                "Shor recovered every classical private key, so DH1–DH4 are known.",
                "The session key also needs SS1 (from CT1) and SS2 (from CT2), which are "
                "ML-KEM secrets that Shor cannot recover.",
                f"Every later key depends on the session key, so message {index + 1} stays secret.",
            ],
        )
    _, body = parse_plaintext(result.plaintext)
    return BreakResult(True, body.decode(errors="replace"), ["the attack worked (unexpected)"])


def impostor_from_oracle(victim: IdentityPublicKeys, oracle: QuantumOracle) -> IdentityKeyPair:
    """What a quantum attacker can build from a victim's PUBLIC identity.

    Shor (the oracle) gives the victim's X25519 and Ed25519 private keys. For
    ML-DSA and ML-KEM there is no such shortcut, so the impostor uses its own
    private keys behind the victim's real public keys. Its public identity,
    and therefore the safety number the target sees, is exactly the victim's.
    """
    own = generate_identity(victim.user_id)
    return IdentityKeyPair(
        user_id=victim.user_id,
        dh=oracle.recover_x25519_keypair(victim.dh_public_key),
        signing=sig.HybridSigningKeyPair(
            ed25519=oracle.recover_ed25519_keypair(victim.signing_public_key.ed25519_public_key),
            ml_dsa=sig.MlDsaKeyPair(
                own.signing.ml_dsa.private_key, victim.signing_public_key.ml_dsa_public_key
            ),
        ),
        kem=kem.MlKemKeyPair(own.kem.decapsulation_key, victim.kem_public_key),
    )
