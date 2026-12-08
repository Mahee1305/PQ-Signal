"""The classical (PQ-off) protocol: plain X3DH and the Double Ratchet.

This is a frozen, self-contained copy of the protocol WITHOUT any
post-quantum parts. It exists only so the attack simulator can show the same
attacks succeeding when ML-KEM and ML-DSA are absent.

It has its own version byte and its own labels. The real protocol rejects
both, so there is no "PQ off" switch anywhere in the real code that an
attacker could flip. It deliberately depends on nothing but the primitives
and the encoding, so later changes to the real protocol never alter it.
"""

import copy
from dataclasses import dataclass, field

from pqsignal.constants import (
    AES_256_KEY_SIZE,
    AES_GCM_NONCE_SIZE,
    CHAIN_KEY_SIZE,
    CHAIN_MESSAGE_KEY_INPUT,
    CHAIN_NEXT_KEY_INPUT,
    CLASSICAL_PROTOCOL_VERSION,
    ED25519_PUBLIC_KEY_SIZE,
    ED25519_SIGNATURE_SIZE,
    HANDSHAKE_F_PREFIX,
    HANDSHAKE_SALT,
    KEY_TYPE_SIGNED_PREKEY,
    LABEL_CLASSICAL_HANDSHAKE,
    LABEL_CLASSICAL_MESSAGE_KEYS,
    LABEL_CLASSICAL_PREKEY_SIGNATURE,
    LABEL_CLASSICAL_ROOT,
    LABEL_CLASSICAL_TRANSCRIPT,
    MAX_SKIP,
    MESSAGE_KEY_SIZE,
    ROLE_INITIATOR,
    ROOT_KEY_SIZE,
    SESSION_KEY_SIZE,
    UINT32_SIZE,
    X25519_KEY_SIZE,
)
from pqsignal.encoding import (
    decode_fields,
    decode_uint32,
    encode_fields,
    encode_uint32,
    require_length,
    require_optional_length,
)
from pqsignal.errors import (
    DecryptionError,
    SkippedMessageLimitError,
    UnknownPrekeyError,
    UnsupportedVersionError,
)
from pqsignal.primitives import aead, dh, kdf, sig

# ---------------------------------------------------------------------------
# Keys and bundles
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClassicalIdentityPublic:
    """A user's public identity: an X25519 key (IK) and an Ed25519 key (IKS)."""

    user_id: str
    dh_public_key: bytes
    signing_public_key: bytes


@dataclass(frozen=True)
class ClassicalIdentity:
    """A user's long-term private keys."""

    user_id: str
    dh: dh.X25519KeyPair
    signing: sig.Ed25519KeyPair

    @property
    def public(self) -> ClassicalIdentityPublic:
        """The public half, which everyone may see."""
        return ClassicalIdentityPublic(
            user_id=self.user_id,
            dh_public_key=self.dh.public_key,
            signing_public_key=self.signing.public_key,
        )


@dataclass(frozen=True)
class ClassicalBundle:
    """What Alice downloads to start a session with Bob."""

    identity: ClassicalIdentityPublic
    signed_prekey_id: int
    signed_prekey_public: bytes
    signed_prekey_signature: bytes
    one_time_prekey_id: int | None
    one_time_prekey_public: bytes | None


@dataclass
class ClassicalPrekeyStore:
    """Bob's private prekeys, looked up by ID."""

    signed_prekeys: dict[int, dh.X25519KeyPair] = field(default_factory=dict)
    one_time_prekeys: dict[int, dh.X25519KeyPair] = field(default_factory=dict)


def generate_classical_identity(user_id: str) -> ClassicalIdentity:
    """Create a user's classical long-term keys."""
    return ClassicalIdentity(
        user_id=user_id,
        dh=dh.generate_x25519_keypair(),
        signing=sig.generate_ed25519_keypair(),
    )


def classical_prekey_signature_message(
    signing_public_key: bytes, key_id: int, prekey: bytes
) -> bytes:
    """The bytes an Ed25519 prekey signature covers (label, signer, type, ID, key)."""
    return encode_fields(
        [
            LABEL_CLASSICAL_PREKEY_SIGNATURE,
            signing_public_key,
            KEY_TYPE_SIGNED_PREKEY,
            encode_uint32(key_id),
            prekey,
        ]
    )


def generate_classical_prekeys(
    identity: ClassicalIdentity, signed_prekey_id: int, one_time_count: int
) -> tuple[ClassicalPrekeyStore, int, bytes, bytes, list[tuple[int, bytes]]]:
    """Create Bob's signed prekey and one-time prekeys.

    Returns the private store plus what is published: the signed prekey's
    ID, public key and signature, and the (ID, public key) one-time prekeys.
    """
    store = ClassicalPrekeyStore()
    signed = dh.generate_x25519_keypair()
    store.signed_prekeys[signed_prekey_id] = signed
    signature = sig.ed25519_sign(
        identity.signing.private_key,
        classical_prekey_signature_message(
            identity.signing.public_key, signed_prekey_id, signed.public_key
        ),
    )
    published_one_time: list[tuple[int, bytes]] = []
    for key_id in range(one_time_count):
        pair = dh.generate_x25519_keypair()
        store.one_time_prekeys[key_id] = pair
        published_one_time.append((key_id, pair.public_key))
    return store, signed_prekey_id, signed.public_key, signature, published_one_time


def serialize_classical_identity(identity: ClassicalIdentityPublic) -> bytes:
    """Encode a public identity for the server and for the handshake prefix."""
    return encode_fields(
        [identity.user_id.encode(), identity.dh_public_key, identity.signing_public_key]
    )


def parse_classical_identity(data: bytes) -> ClassicalIdentityPublic:
    """Decode a public identity, checking every key size."""
    user_id, dh_public, signing_public = decode_fields(data, 3)
    return ClassicalIdentityPublic(
        user_id=user_id.decode(),
        dh_public_key=require_length(dh_public, X25519_KEY_SIZE, "IK"),
        signing_public_key=require_length(signing_public, ED25519_PUBLIC_KEY_SIZE, "IKS"),
    )


def serialize_classical_signed_prekey(key_id: int, public_key: bytes, signature: bytes) -> bytes:
    """Encode a signed prekey as the opaque blob the server stores."""
    return encode_fields([encode_uint32(key_id), public_key, signature])


def serialize_classical_one_time_prekey(key_id: int, public_key: bytes) -> bytes:
    """Encode a one-time prekey as the opaque blob the server stores."""
    return encode_fields([encode_uint32(key_id), public_key])


def parse_classical_bundle(
    identity_blob: bytes, signed_prekey_blob: bytes, one_time_prekey_blob: bytes | None
) -> ClassicalBundle:
    """Rebuild a bundle from the blobs the server hands out."""
    spk_id, spk_public, spk_signature = decode_fields(signed_prekey_blob, 3)
    one_time_id: int | None = None
    one_time_public: bytes | None = None
    if one_time_prekey_blob is not None:
        opk_id, opk_public = decode_fields(one_time_prekey_blob, 2)
        one_time_id = decode_uint32(opk_id)
        one_time_public = require_length(opk_public, X25519_KEY_SIZE, "OPK")
    return ClassicalBundle(
        identity=parse_classical_identity(identity_blob),
        signed_prekey_id=decode_uint32(spk_id),
        signed_prekey_public=require_length(spk_public, X25519_KEY_SIZE, "SPK"),
        signed_prekey_signature=require_length(spk_signature, ED25519_SIGNATURE_SIZE, "SPK sig"),
        one_time_prekey_id=one_time_id,
        one_time_prekey_public=one_time_public,
    )


# ---------------------------------------------------------------------------
# X3DH
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClassicalPrefix:
    """What Alice sends with her first messages so Bob can run X3DH too."""

    alice_identity: ClassicalIdentityPublic
    ephemeral_public_key: bytes
    signed_prekey_id: int
    one_time_prekey_id: int | None


def serialize_classical_prefix(prefix: ClassicalPrefix) -> bytes:
    """Encode the handshake prefix."""
    return encode_fields(
        [
            CLASSICAL_PROTOCOL_VERSION,
            serialize_classical_identity(prefix.alice_identity),
            prefix.ephemeral_public_key,
            encode_uint32(prefix.signed_prekey_id),
            (
                encode_uint32(prefix.one_time_prekey_id)
                if prefix.one_time_prekey_id is not None
                else b""
            ),
        ]
    )


def parse_classical_prefix(data: bytes) -> ClassicalPrefix:
    """Decode the handshake prefix, rejecting other protocol versions."""
    version, identity, ephemeral, spk_id, opk_id = decode_fields(data, 5)
    if version != CLASSICAL_PROTOCOL_VERSION:
        raise UnsupportedVersionError("not a classical-variant prefix")
    optional_opk = require_optional_length(opk_id, UINT32_SIZE, "OPK id")
    return ClassicalPrefix(
        alice_identity=parse_classical_identity(identity),
        ephemeral_public_key=require_length(ephemeral, X25519_KEY_SIZE, "EK"),
        signed_prekey_id=decode_uint32(spk_id),
        one_time_prekey_id=decode_uint32(optional_opk) if optional_opk is not None else None,
    )


def classical_transcript_hash(
    prefix: ClassicalPrefix,
    bob_identity: ClassicalIdentityPublic,
    signed_prekey_public: bytes,
    one_time_prekey_public: bytes | None,
) -> bytes:
    """Hash everything the X3DH key depends on, with roles and versions."""
    return kdf.sha512(
        encode_fields(
            [
                LABEL_CLASSICAL_TRANSCRIPT,
                CLASSICAL_PROTOCOL_VERSION,
                ROLE_INITIATOR,
                serialize_classical_identity(prefix.alice_identity),
                serialize_classical_identity(bob_identity),
                signed_prekey_public,
                encode_uint32(prefix.signed_prekey_id),
                one_time_prekey_public if one_time_prekey_public is not None else b"",
                (
                    encode_uint32(prefix.one_time_prekey_id)
                    if prefix.one_time_prekey_id is not None
                    else b""
                ),
                prefix.ephemeral_public_key,
            ]
        )
    )


def classical_session_key(dh_outputs: list[bytes], transcript_hash: bytes) -> bytes:
    """SK = HKDF(F || DH1 || DH2 || DH3 || [DH4]): the X3DH key derivation."""
    return kdf.hkdf_sha512(
        salt=HANDSHAKE_SALT,
        ikm=HANDSHAKE_F_PREFIX + b"".join(dh_outputs),
        info=LABEL_CLASSICAL_HANDSHAKE + transcript_hash,
        length=SESSION_KEY_SIZE,
    )


@dataclass(frozen=True)
class ClassicalHandshakeResult:
    """The outcome of X3DH for either side."""

    session_key: bytes
    transcript_hash: bytes
    prefix: ClassicalPrefix
    bob_signed_prekey: bytes


def start_classical_handshake(
    identity: ClassicalIdentity, bundle: ClassicalBundle
) -> ClassicalHandshakeResult:
    """Alice's side of X3DH: verify the bundle, then compute DH1..DH4 and SK."""
    sig.ed25519_verify(
        bundle.identity.signing_public_key,
        classical_prekey_signature_message(
            bundle.identity.signing_public_key,
            bundle.signed_prekey_id,
            bundle.signed_prekey_public,
        ),
        bundle.signed_prekey_signature,
    )
    ephemeral = dh.generate_x25519_keypair()
    dh_outputs = [
        dh.x25519_shared_secret(identity.dh.private_key, bundle.signed_prekey_public),
        dh.x25519_shared_secret(ephemeral.private_key, bundle.identity.dh_public_key),
        dh.x25519_shared_secret(ephemeral.private_key, bundle.signed_prekey_public),
    ]
    if bundle.one_time_prekey_public is not None:
        dh_outputs.append(
            dh.x25519_shared_secret(ephemeral.private_key, bundle.one_time_prekey_public)
        )
    prefix = ClassicalPrefix(
        alice_identity=identity.public,
        ephemeral_public_key=ephemeral.public_key,
        signed_prekey_id=bundle.signed_prekey_id,
        one_time_prekey_id=bundle.one_time_prekey_id,
    )
    transcript_hash = classical_transcript_hash(
        prefix, bundle.identity, bundle.signed_prekey_public, bundle.one_time_prekey_public
    )
    return ClassicalHandshakeResult(
        session_key=classical_session_key(dh_outputs, transcript_hash),
        transcript_hash=transcript_hash,
        prefix=prefix,
        bob_signed_prekey=bundle.signed_prekey_public,
    )


def accept_classical_handshake(
    identity: ClassicalIdentity, store: ClassicalPrekeyStore, prefix: ClassicalPrefix
) -> tuple[ClassicalHandshakeResult, dh.X25519KeyPair]:
    """Bob's side of X3DH: look prekeys up by ID and compute the same SK.

    Returns the result and Bob's signed prekey pair, which is his first
    ratchet key. One-time prekeys are deleted only after a successful
    decryption (see delete_used_classical_prekey).
    """
    signed = store.signed_prekeys.get(prefix.signed_prekey_id)
    if signed is None:
        raise UnknownPrekeyError("unknown signed prekey")
    one_time: dh.X25519KeyPair | None = None
    if prefix.one_time_prekey_id is not None:
        one_time = store.one_time_prekeys.get(prefix.one_time_prekey_id)
        if one_time is None:
            raise UnknownPrekeyError("unknown or used one-time prekey")
    dh_outputs = [
        dh.x25519_shared_secret(signed.private_key, prefix.alice_identity.dh_public_key),
        dh.x25519_shared_secret(identity.dh.private_key, prefix.ephemeral_public_key),
        dh.x25519_shared_secret(signed.private_key, prefix.ephemeral_public_key),
    ]
    if one_time is not None:
        dh_outputs.append(
            dh.x25519_shared_secret(one_time.private_key, prefix.ephemeral_public_key)
        )
    transcript_hash = classical_transcript_hash(
        prefix,
        identity.public,
        signed.public_key,
        one_time.public_key if one_time is not None else None,
    )
    result = ClassicalHandshakeResult(
        session_key=classical_session_key(dh_outputs, transcript_hash),
        transcript_hash=transcript_hash,
        prefix=prefix,
        bob_signed_prekey=signed.public_key,
    )
    return result, signed


def delete_used_classical_prekey(store: ClassicalPrekeyStore, prefix: ClassicalPrefix) -> None:
    """Delete the one-time prekey a successful handshake used."""
    if prefix.one_time_prekey_id is not None:
        store.one_time_prekeys.pop(prefix.one_time_prekey_id, None)


# ---------------------------------------------------------------------------
# The Double Ratchet
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClassicalHeader:
    """The readable part of each message: ratchet key and message counters."""

    ratchet_public_key: bytes
    previous_chain_length: int
    message_number: int


@dataclass
class ClassicalRatchetState:
    """Everything one side needs to encrypt and decrypt in a session."""

    transcript_hash: bytes
    root_key: bytes
    own_ratchet: dh.X25519KeyPair
    peer_ratchet_public_key: bytes | None
    sending_chain_key: bytes | None
    receiving_chain_key: bytes | None
    sending_message_number: int = 0
    receiving_message_number: int = 0
    previous_sending_chain_length: int = 0
    skipped_message_keys: dict[tuple[bytes, int], bytes] = field(default_factory=dict)


def serialize_classical_header(header: ClassicalHeader) -> bytes:
    """Encode a message header."""
    return encode_fields(
        [
            CLASSICAL_PROTOCOL_VERSION,
            header.ratchet_public_key,
            encode_uint32(header.previous_chain_length),
            encode_uint32(header.message_number),
        ]
    )


def parse_classical_header(data: bytes) -> ClassicalHeader:
    """Decode a message header, rejecting other protocol versions."""
    version, ratchet, previous, number = decode_fields(data, 4)
    if version != CLASSICAL_PROTOCOL_VERSION:
        raise UnsupportedVersionError("not a classical-variant header")
    return ClassicalHeader(
        ratchet_public_key=require_length(ratchet, X25519_KEY_SIZE, "ratchet key"),
        previous_chain_length=decode_uint32(previous),
        message_number=decode_uint32(number),
    )


def classical_root_step(
    root_key: bytes, dh_output: bytes, transcript_hash: bytes
) -> tuple[bytes, bytes]:
    """RK, CK = HKDF(salt=RK, ikm=DH): one DH ratchet step."""
    output = kdf.hkdf_sha512(
        salt=root_key,
        ikm=dh_output,
        info=LABEL_CLASSICAL_ROOT + transcript_hash,
        length=ROOT_KEY_SIZE + CHAIN_KEY_SIZE,
    )
    return output[:ROOT_KEY_SIZE], output[ROOT_KEY_SIZE:]


def classical_chain_step(chain_key: bytes) -> tuple[bytes, bytes]:
    """Advance a chain: returns (next chain key, message key)."""
    message_key = kdf.hmac_sha512(chain_key, CHAIN_MESSAGE_KEY_INPUT)[:MESSAGE_KEY_SIZE]
    next_chain_key = kdf.hmac_sha512(chain_key, CHAIN_NEXT_KEY_INPUT)[:CHAIN_KEY_SIZE]
    return next_chain_key, message_key


def classical_message_key_and_nonce(message_key: bytes) -> tuple[bytes, bytes]:
    """Expand a message key into an AES-256 key and a nonce."""
    material = kdf.hkdf_sha512(
        salt=b"",
        ikm=message_key,
        info=LABEL_CLASSICAL_MESSAGE_KEYS,
        length=AES_256_KEY_SIZE + AES_GCM_NONCE_SIZE,
    )
    return material[:AES_256_KEY_SIZE], material[AES_256_KEY_SIZE:]


def init_classical_ratchet_as_alice(
    result: ClassicalHandshakeResult,
) -> ClassicalRatchetState:
    """Alice starts with a fresh ratchet key and a sending chain."""
    own = dh.generate_x25519_keypair()
    root_key, sending_chain = classical_root_step(
        result.session_key,
        dh.x25519_shared_secret(own.private_key, result.bob_signed_prekey),
        result.transcript_hash,
    )
    return ClassicalRatchetState(
        transcript_hash=result.transcript_hash,
        root_key=root_key,
        own_ratchet=own,
        peer_ratchet_public_key=result.bob_signed_prekey,
        sending_chain_key=sending_chain,
        receiving_chain_key=None,
    )


def init_classical_ratchet_as_bob(
    result: ClassicalHandshakeResult, signed_prekey: dh.X25519KeyPair
) -> ClassicalRatchetState:
    """Bob starts with his signed prekey as his ratchet key and no chains yet."""
    return ClassicalRatchetState(
        transcript_hash=result.transcript_hash,
        root_key=result.session_key,
        own_ratchet=signed_prekey,
        peer_ratchet_public_key=None,
        sending_chain_key=None,
        receiving_chain_key=None,
    )


def classical_encrypt(state: ClassicalRatchetState, plaintext: bytes) -> bytes:
    """Encrypt one message and return the encoded header and ciphertext."""
    if state.sending_chain_key is None:
        raise DecryptionError("no sending chain yet")
    state.sending_chain_key, message_key = classical_chain_step(state.sending_chain_key)
    header = ClassicalHeader(
        ratchet_public_key=state.own_ratchet.public_key,
        previous_chain_length=state.previous_sending_chain_length,
        message_number=state.sending_message_number,
    )
    state.sending_message_number += 1
    header_bytes = serialize_classical_header(header)
    key, nonce = classical_message_key_and_nonce(message_key)
    ciphertext = aead.aes_256_gcm_encrypt(
        key, nonce, plaintext, encode_fields([state.transcript_hash, header_bytes])
    )
    return encode_fields([header_bytes, ciphertext])


def _skip_classical_keys(state: ClassicalRatchetState, until: int) -> None:
    """Store message keys of messages that have not arrived yet (up to MAX_SKIP)."""
    if state.receiving_chain_key is None or state.peer_ratchet_public_key is None:
        return
    if until - state.receiving_message_number > MAX_SKIP:
        raise SkippedMessageLimitError("too many skipped messages")
    while state.receiving_message_number < until:
        state.receiving_chain_key, message_key = classical_chain_step(state.receiving_chain_key)
        state.skipped_message_keys[
            (state.peer_ratchet_public_key, state.receiving_message_number)
        ] = message_key
        state.receiving_message_number += 1


def classical_decrypt(
    state: ClassicalRatchetState, data: bytes
) -> tuple[ClassicalRatchetState, bytes]:
    """Decrypt one message. Returns the updated state copy and the plaintext.

    The given state is never changed: work happens on a copy, which the
    caller keeps only if decryption succeeded.
    """
    header_bytes, ciphertext = decode_fields(data, 2)
    header = parse_classical_header(header_bytes)
    working = copy.deepcopy(state)

    skipped_key = working.skipped_message_keys.pop(
        (header.ratchet_public_key, header.message_number), None
    )
    if skipped_key is not None:
        message_key = skipped_key
    else:
        if header.ratchet_public_key != working.peer_ratchet_public_key:
            # A new ratchet key: finish the old chain, then do a DH ratchet step.
            _skip_classical_keys(working, header.previous_chain_length)
            working.previous_sending_chain_length = working.sending_message_number
            working.sending_message_number = 0
            working.receiving_message_number = 0
            working.peer_ratchet_public_key = header.ratchet_public_key
            working.root_key, working.receiving_chain_key = classical_root_step(
                working.root_key,
                dh.x25519_shared_secret(working.own_ratchet.private_key, header.ratchet_public_key),
                working.transcript_hash,
            )
            working.own_ratchet = dh.generate_x25519_keypair()
            working.root_key, working.sending_chain_key = classical_root_step(
                working.root_key,
                dh.x25519_shared_secret(working.own_ratchet.private_key, header.ratchet_public_key),
                working.transcript_hash,
            )
        _skip_classical_keys(working, header.message_number)
        if working.receiving_chain_key is None:
            raise DecryptionError("no receiving chain")
        working.receiving_chain_key, message_key = classical_chain_step(working.receiving_chain_key)
        working.receiving_message_number += 1

    key, nonce = classical_message_key_and_nonce(message_key)
    plaintext = aead.aes_256_gcm_decrypt(
        key, nonce, ciphertext, encode_fields([working.transcript_hash, header_bytes])
    )
    return working, plaintext


# ---------------------------------------------------------------------------
# Initial messages
# ---------------------------------------------------------------------------


def build_classical_initial_message(prefix: ClassicalPrefix, ratchet_message: bytes) -> bytes:
    """A first message: the handshake prefix plus a normal ratchet message."""
    return encode_fields([serialize_classical_prefix(prefix), ratchet_message])


def split_classical_initial_message(data: bytes) -> tuple[bytes, ClassicalPrefix, bytes]:
    """Split a first message into (prefix bytes, parsed prefix, ratchet message)."""
    prefix_bytes, ratchet_message = decode_fields(data, 2)
    return prefix_bytes, parse_classical_prefix(prefix_bytes), ratchet_message
