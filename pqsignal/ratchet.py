"""The Double Ratchet with ML-KEM in every step: a fresh key for every message.

Two ratchets work together:

* The symmetric ratchet (a KDF chain) derives one message key per message:
      MK  = HMAC(CK, 0x01)        CK' = HMAC(CK, 0x02)
  HMAC is one-way, so old keys cannot be recomputed: forward secrecy.

* The DH-and-KEM ratchet: whenever the direction of the conversation
  changes, the new sender makes a new ratchet key pair (an X25519 key AND
  an ML-KEM-768 key) and mixes two fresh secrets into the root key:
      dh       = DH(new X25519 key, peer's X25519 key)
      (ct, ss) = ML-KEM-768.Encaps(peer's ML-KEM key)
      RK', CK  = HKDF(salt = RK, ikm = dh || ss, info = label || T || ct)
  A thief who stole the state is locked out again after one round trip:
  post-compromise security. A quantum attacker can recompute every `dh`,
  but not `ss`, so the session heals even against Shor's algorithm.

Bob's very first sending chain also mixes in SS3, a secret Bob encapsulates
to Alice's long-term ML-KEM identity key (CT3). Only the real Alice can
recover SS3, so an impersonator of Alice (who knows SK) can read nothing Bob
writes. The same step yields a confirmation key, which Alice uses to prove
she recovered SS3.

Decryption always works on a copy of the state; the caller keeps the copy
only if the message authenticated. A garbage message therefore can never
damage a session.
"""

import copy
from dataclasses import dataclass, field
from enum import Enum

from pqsignal.constants import (
    AES_256_KEY_SIZE,
    AES_GCM_NONCE_SIZE,
    CHAIN_KEY_SIZE,
    CHAIN_MESSAGE_KEY_INPUT,
    CHAIN_NEXT_KEY_INPUT,
    CONFIRMATION_KEY_SIZE,
    LABEL_MESSAGE_KEYS,
    LABEL_ROOT,
    LABEL_ROOT_ALICE_FIRST,
    LABEL_ROOT_BOB_FIRST,
    MAX_SKIP,
    MESSAGE_KEY_SIZE,
    ROOT_KEY_SIZE,
)
from pqsignal.encoding import encode_fields
from pqsignal.errors import DecryptionError, SessionError, SkippedMessageLimitError
from pqsignal.messages import MessageHeader, RatchetMessage, serialize_header
from pqsignal.primitives import aead, dh, kem
from pqsignal.primitives.kdf import hkdf_sha512, hmac_sha512


class Role(Enum):
    """Which side of the session this state belongs to."""

    ALICE = "alice"
    BOB = "bob"


@dataclass(frozen=True)
class RatchetKeyPair:
    """A party's current ratchet key: an X25519 key and an ML-KEM-768 key, made together.

    Bob's very first ratchet key is his signed prekey, which has no ML-KEM
    half; every later ratchet key has both.
    """

    dh: dh.X25519KeyPair
    kem: kem.MlKemKeyPair | None


@dataclass
class RatchetState:
    """Everything one party needs to encrypt and decrypt within a session.

    * Chain counts number the chains in order (1 = first chain), so the
      session layer can tell which chain a message arrived on.
    * `pending_kem_ciphertext` is the ML-KEM ciphertext that started our
      current sending chain; every message of the chain repeats it.
    * For Bob's first step: both sides keep Alice's identity encapsulation
      key (Bob encapsulates CT3 to it; both bind it into the key
      derivation). Alice keeps her identity decapsulation key here only
      until she has processed CT3. Both then keep CT3 and the confirmation key.
    """

    role: Role
    transcript_hash: bytes
    root_key: bytes
    own_ratchet: RatchetKeyPair
    peer_ratchet_public_key: bytes | None
    peer_kem_encapsulation_key: bytes | None = None
    pending_kem_ciphertext: bytes | None = None
    sending_chain_key: bytes | None = None
    receiving_chain_key: bytes | None = None
    sending_message_number: int = 0
    receiving_message_number: int = 0
    previous_sending_chain_length: int = 0
    sending_chain_count: int = 0
    receiving_chain_count: int = 0
    identity_kem_decapsulation_key: bytes | None = None
    alice_identity_kem_public_key: bytes | None = None
    identity_ciphertext: bytes | None = None
    confirmation_key: bytes | None = None
    # (sender's ratchet public key, message number) -> (message key, chain number)
    skipped_message_keys: dict[tuple[bytes, int], tuple[bytes, int]] = field(default_factory=dict)


@dataclass(frozen=True)
class DecryptionResult:
    """The outcome of a successful decryption.

    `state` is the updated copy to keep; the original is left untouched.
    `receiving_chain_number` says which of the peer's chains the message was on.
    """

    state: RatchetState
    plaintext: bytes
    header: MessageHeader
    receiving_chain_number: int


# ---------------------------------------------------------------------------
# Key derivation steps
# ---------------------------------------------------------------------------


def _split_root_output(output: bytes) -> tuple[bytes, bytes]:
    """Split HKDF output into (new root key, new chain key)."""
    return output[:ROOT_KEY_SIZE], output[ROOT_KEY_SIZE : ROOT_KEY_SIZE + CHAIN_KEY_SIZE]


def root_step_alice_first(
    session_key: bytes, dh_output: bytes, transcript_hash: bytes
) -> tuple[bytes, bytes]:
    """Alice's first chain: RK, CK = HKDF(salt = SK, ikm = DH(Alice's ratchet key, SPK_B)).

    Bob has no ratchet key yet, so his signed prekey plays that role, and
    there is no KEM step. The chain is still post-quantum secret because the
    salt SK already depends on SS1 and SS2.
    """
    output = hkdf_sha512(
        salt=session_key,
        ikm=dh_output,
        info=LABEL_ROOT_ALICE_FIRST + transcript_hash,
        length=ROOT_KEY_SIZE + CHAIN_KEY_SIZE,
    )
    return _split_root_output(output)


def root_step(
    root_key: bytes,
    dh_output: bytes,
    kem_secret: bytes,
    transcript_hash: bytes,
    kem_ciphertext: bytes,
) -> tuple[bytes, bytes]:
    """A normal ratchet step: RK, CK = HKDF(salt = RK, ikm = DH || ss, info = label || T || ct).

    `ct` is in the info because ML-KEM's shared secret is not guaranteed to
    pin down the ciphertext that produced it.
    """
    output = hkdf_sha512(
        salt=root_key,
        ikm=dh_output + kem_secret,
        info=LABEL_ROOT + transcript_hash + kem_ciphertext,
        length=ROOT_KEY_SIZE + CHAIN_KEY_SIZE,
    )
    return _split_root_output(output)


def root_step_bob_first(
    root_key: bytes,
    dh_output: bytes,
    kem_secret: bytes,
    identity_secret: bytes,
    transcript_hash: bytes,
    kem_ciphertext: bytes,
    identity_ciphertext: bytes,
    alice_identity_kem_public: bytes,
) -> tuple[bytes, bytes, bytes]:
    """Bob's first chain: RK, CK, K_conf = HKDF(salt = RK, ikm = DH || ss || SS3, ...).

    SS3 makes Bob's very first reply unreadable to anyone but the real
    Alice. Both ciphertexts and Alice's identity key go into the info, for
    the same binding reason as above. The extra 32 output bytes are the
    confirmation key.
    """
    output = hkdf_sha512(
        salt=root_key,
        ikm=dh_output + kem_secret + identity_secret,
        info=(
            LABEL_ROOT_BOB_FIRST
            + transcript_hash
            + kem_ciphertext
            + identity_ciphertext
            + alice_identity_kem_public
        ),
        length=ROOT_KEY_SIZE + CHAIN_KEY_SIZE + CONFIRMATION_KEY_SIZE,
    )
    root, chain = _split_root_output(output)
    return root, chain, output[ROOT_KEY_SIZE + CHAIN_KEY_SIZE :]


def chain_step(chain_key: bytes) -> tuple[bytes, bytes]:
    """Advance a chain by one message. Returns (next chain key, message key).

    Both are the first 32 bytes of an HMAC-SHA-512 output; part of a
    pseudorandom output is still pseudorandom.
    """
    message_key = hmac_sha512(chain_key, CHAIN_MESSAGE_KEY_INPUT)[:MESSAGE_KEY_SIZE]
    next_chain_key = hmac_sha512(chain_key, CHAIN_NEXT_KEY_INPUT)[:CHAIN_KEY_SIZE]
    return next_chain_key, message_key


def derive_message_key_and_nonce(message_key: bytes) -> tuple[bytes, bytes]:
    """Expand one message key into an AES-256 key and a 12-byte nonce.

    Each message key is used exactly once, so deriving the nonce from it can
    never repeat a (key, nonce) pair.
    """
    material = hkdf_sha512(
        salt=b"",
        ikm=message_key,
        info=LABEL_MESSAGE_KEYS,
        length=AES_256_KEY_SIZE + AES_GCM_NONCE_SIZE,
    )
    return material[:AES_256_KEY_SIZE], material[AES_256_KEY_SIZE:]


def build_associated_data(transcript_hash: bytes, header: MessageHeader) -> bytes:
    """AES-GCM associated data: the session's T and the exact header bytes.

    The header must be readable before decryption, but changing any bit of
    it (or moving the message to another session) makes decryption fail.
    """
    return encode_fields([transcript_hash, serialize_header(header)])


# ---------------------------------------------------------------------------
# Starting a ratchet
# ---------------------------------------------------------------------------


def generate_ratchet_keypair() -> RatchetKeyPair:
    """Create a party's next ratchet key: a new X25519 pair and a new ML-KEM-768 pair."""
    return RatchetKeyPair(
        dh=dh.generate_x25519_keypair(),
        kem=kem.generate_ml_kem_keypair(kem.ML_KEM_768),
    )


def init_ratchet_as_alice(
    session_key: bytes,
    transcript_hash: bytes,
    bob_signed_prekey_public: bytes,
    alice_identity_kem: kem.MlKemKeyPair,
) -> RatchetState:
    """Alice starts with a new ratchet key and a sending chain, so she can write at once.

    She also keeps her identity decapsulation key, to recover SS3 from
    Bob's first chain.
    """
    own_ratchet = generate_ratchet_keypair()
    root_key, sending_chain_key = root_step_alice_first(
        session_key,
        dh.x25519_shared_secret(own_ratchet.dh.private_key, bob_signed_prekey_public),
        transcript_hash,
    )
    return RatchetState(
        role=Role.ALICE,
        transcript_hash=transcript_hash,
        root_key=root_key,
        own_ratchet=own_ratchet,
        peer_ratchet_public_key=bob_signed_prekey_public,
        sending_chain_key=sending_chain_key,
        sending_chain_count=1,
        identity_kem_decapsulation_key=alice_identity_kem.decapsulation_key,
        alice_identity_kem_public_key=alice_identity_kem.encapsulation_key,
    )


def init_ratchet_as_bob(
    session_key: bytes,
    transcript_hash: bytes,
    signed_prekey: dh.X25519KeyPair,
    alice_identity_kem_public: bytes,
) -> RatchetState:
    """Bob starts with SK as his root key and his signed prekey as his ratchet key.

    He has no chains until Alice's first message arrives. He keeps Alice's
    identity encapsulation key to create CT3 in his first step.
    """
    return RatchetState(
        role=Role.BOB,
        transcript_hash=transcript_hash,
        root_key=session_key,
        own_ratchet=RatchetKeyPair(dh=signed_prekey, kem=None),
        peer_ratchet_public_key=None,
        alice_identity_kem_public_key=alice_identity_kem_public,
    )


# ---------------------------------------------------------------------------
# Ratchet steps on receipt of a new ratchet key
# ---------------------------------------------------------------------------


def _decapsulate_ratchet_secret(state: RatchetState, header: MessageHeader) -> tuple[bytes, bytes]:
    """Recover `ss` from the header's ML-KEM ciphertext with our current ratchet key.

    Returns (ss, ct). The decapsulation key is replaced by the sending step
    that immediately follows, so it is used exactly once.
    """
    if header.kem_ciphertext is None or state.own_ratchet.kem is None:
        raise DecryptionError("this chain must start with an ML-KEM ciphertext")
    kem_secret = kem.ml_kem_decapsulate(
        kem.ML_KEM_768, state.own_ratchet.kem.decapsulation_key, header.kem_ciphertext
    )
    return kem_secret, header.kem_ciphertext


def perform_receiving_step(state: RatchetState, header: MessageHeader) -> None:
    """Derive the receiving chain for the peer's new ratchet key."""
    # Check the peer's new ML-KEM key before trusting anything derived from it.
    kem.validate_encapsulation_key(kem.ML_KEM_768, header.kem_encapsulation_key)
    dh_output = dh.x25519_shared_secret(state.own_ratchet.dh.private_key, header.ratchet_public_key)
    if state.role is Role.BOB and state.receiving_chain_count == 0:
        # Alice's first chain was made with Bob's signed prekey (see init_ratchet_as_alice).
        state.root_key, state.receiving_chain_key = root_step_alice_first(
            state.root_key, dh_output, state.transcript_hash
        )
    elif state.role is Role.ALICE and state.receiving_chain_count == 0:
        receive_bob_first_chain(state, header, dh_output)
    else:
        kem_secret, kem_ciphertext = _decapsulate_ratchet_secret(state, header)
        state.root_key, state.receiving_chain_key = root_step(
            state.root_key, dh_output, kem_secret, state.transcript_hash, kem_ciphertext
        )
    state.peer_ratchet_public_key = header.ratchet_public_key
    state.peer_kem_encapsulation_key = header.kem_encapsulation_key
    state.receiving_message_number = 0
    state.receiving_chain_count += 1


def receive_bob_first_chain(state: RatchetState, header: MessageHeader, dh_output: bytes) -> None:
    """Alice's side of Bob's first step: recover ss and SS3, and derive the same keys.

    Afterwards she deletes her copy of the identity decapsulation key: it is
    needed only once per session.
    """
    if header.identity_ciphertext is None or state.identity_kem_decapsulation_key is None:
        raise DecryptionError("Bob's first chain must carry CT3")
    if state.alice_identity_kem_public_key is None:
        raise SessionError("Alice's identity KEM key is missing from her state")
    kem_secret, kem_ciphertext = _decapsulate_ratchet_secret(state, header)
    identity_secret = kem.ml_kem_decapsulate(
        kem.ML_KEM_1024, state.identity_kem_decapsulation_key, header.identity_ciphertext
    )
    state.root_key, state.receiving_chain_key, state.confirmation_key = root_step_bob_first(
        state.root_key,
        dh_output,
        kem_secret,
        identity_secret,
        state.transcript_hash,
        kem_ciphertext,
        header.identity_ciphertext,
        state.alice_identity_kem_public_key,
    )
    state.identity_ciphertext = header.identity_ciphertext
    state.identity_kem_decapsulation_key = None


def perform_sending_step(state: RatchetState) -> None:
    """Make a new ratchet key pair and a new sending chain for our reply.

    The new chain mixes in a DH with the peer's X25519 key and an ML-KEM
    secret encapsulated to the peer's ML-KEM key. Bob's first sending chain
    also encapsulates SS3 to Alice's identity key.
    """
    if state.peer_ratchet_public_key is None or state.peer_kem_encapsulation_key is None:
        raise SessionError("cannot start a sending chain before knowing the peer's keys")
    state.own_ratchet = generate_ratchet_keypair()
    dh_output = dh.x25519_shared_secret(
        state.own_ratchet.dh.private_key, state.peer_ratchet_public_key
    )
    encapsulation = kem.ml_kem_encapsulate(kem.ML_KEM_768, state.peer_kem_encapsulation_key)
    if state.role is Role.BOB and state.sending_chain_count == 0:
        send_bob_first_chain(state, dh_output, encapsulation)
    else:
        state.root_key, state.sending_chain_key = root_step(
            state.root_key,
            dh_output,
            encapsulation.shared_secret,
            state.transcript_hash,
            encapsulation.ciphertext,
        )
    state.pending_kem_ciphertext = encapsulation.ciphertext
    state.previous_sending_chain_length = state.sending_message_number
    state.sending_message_number = 0
    state.sending_chain_count += 1


def send_bob_first_chain(
    state: RatchetState, dh_output: bytes, encapsulation: kem.MlKemEncapsulation
) -> None:
    """Bob's first step: (CT3, SS3) = Encaps(IKK_A), mixed into his first sending chain."""
    if state.alice_identity_kem_public_key is None:
        raise SessionError("Bob needs Alice's identity KEM key for his first chain")
    identity_encapsulation = kem.ml_kem_encapsulate(
        kem.ML_KEM_1024, state.alice_identity_kem_public_key
    )
    state.root_key, state.sending_chain_key, state.confirmation_key = root_step_bob_first(
        state.root_key,
        dh_output,
        encapsulation.shared_secret,
        identity_encapsulation.shared_secret,
        state.transcript_hash,
        encapsulation.ciphertext,
        identity_encapsulation.ciphertext,
        state.alice_identity_kem_public_key,
    )
    state.identity_ciphertext = identity_encapsulation.ciphertext


def skip_message_keys(state: RatchetState, until: int) -> None:
    """Derive and store the keys of messages before `until` that have not arrived yet.

    The limit stops a fake header with an enormous message number from
    forcing us to compute and store millions of keys.
    """
    if state.receiving_chain_key is None or state.peer_ratchet_public_key is None:
        return
    to_skip = until - state.receiving_message_number
    if to_skip > MAX_SKIP or len(state.skipped_message_keys) + max(to_skip, 0) > MAX_SKIP:
        raise SkippedMessageLimitError(f"refusing to skip {to_skip} messages")
    while state.receiving_message_number < until:
        state.receiving_chain_key, message_key = chain_step(state.receiving_chain_key)
        state.skipped_message_keys[
            (state.peer_ratchet_public_key, state.receiving_message_number)
        ] = (message_key, state.receiving_chain_count)
        state.receiving_message_number += 1


# ---------------------------------------------------------------------------
# Encrypting and decrypting
# ---------------------------------------------------------------------------


def encrypt_message(
    state: RatchetState, plaintext: bytes, confirmation_tag: bytes | None = None
) -> RatchetMessage:
    """Encrypt one message under the next key of our sending chain. Advances `state`.

    Every message repeats our ML-KEM key and the ciphertext that started the
    chain; Bob's first chain also repeats CT3. The session layer passes
    Alice's confirmation tag when one is due.
    """
    if state.sending_chain_key is None or state.own_ratchet.kem is None:
        raise SessionError("no sending chain yet")
    state.sending_chain_key, message_key = chain_step(state.sending_chain_key)
    on_bob_first_chain = state.role is Role.BOB and state.sending_chain_count == 1
    header = MessageHeader(
        ratchet_public_key=state.own_ratchet.dh.public_key,
        kem_encapsulation_key=state.own_ratchet.kem.encapsulation_key,
        kem_ciphertext=state.pending_kem_ciphertext,
        previous_chain_length=state.previous_sending_chain_length,
        message_number=state.sending_message_number,
        identity_ciphertext=state.identity_ciphertext if on_bob_first_chain else None,
        confirmation_tag=confirmation_tag,
    )
    state.sending_message_number += 1

    key, nonce = derive_message_key_and_nonce(message_key)
    ciphertext = aead.aes_256_gcm_encrypt(
        key, nonce, plaintext, build_associated_data(state.transcript_hash, header)
    )
    return RatchetMessage(header=header, ciphertext=ciphertext)


def decrypt_message(state: RatchetState, message: RatchetMessage) -> DecryptionResult:
    """Decrypt one message. Never modifies `state`; returns an updated copy on success.

    Raises DecryptionError (or another PQSignalError) on failure.
    """
    working = copy.deepcopy(state)
    header = message.header

    skipped = working.skipped_message_keys.pop(
        (header.ratchet_public_key, header.message_number), None
    )
    if skipped is not None:
        # A late message whose key we stored earlier.
        message_key, chain_number = skipped
    else:
        if header.ratchet_public_key != working.peer_ratchet_public_key:
            # The peer has a new ratchet key: store the rest of the old chain's
            # keys, then do a receiving step and a sending step.
            skip_message_keys(working, header.previous_chain_length)
            perform_receiving_step(working, header)
            perform_sending_step(working)
        if header.message_number < working.receiving_message_number:
            raise DecryptionError("message was already received (or is too old)")
        skip_message_keys(working, header.message_number)
        if working.receiving_chain_key is None:
            raise DecryptionError("no receiving chain for this message")
        working.receiving_chain_key, message_key = chain_step(working.receiving_chain_key)
        working.receiving_message_number += 1
        chain_number = working.receiving_chain_count

    key, nonce = derive_message_key_and_nonce(message_key)
    plaintext = aead.aes_256_gcm_decrypt(
        key, nonce, message.ciphertext, build_associated_data(working.transcript_hash, header)
    )
    return DecryptionResult(
        state=working, plaintext=plaintext, header=header, receiving_chain_number=chain_number
    )
