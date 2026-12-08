"""The handshake: how Alice and Bob derive the session key SK.

Alice, using Bob's prekey bundle while Bob may be offline, computes:

    DH1 = DH(IK_A, SPK_B)     authenticates Alice (classically)
    DH2 = DH(EK_A, IK_B)      authenticates Bob (classically)
    DH3 = DH(EK_A, SPK_B)     forward secrecy
    DH4 = DH(EK_A, OPK_B)     extra forward secrecy and replay protection (if an OPK exists)
    (CT1, SS1) = ML-KEM-1024.Encaps(Bob's PQ prekey)     secrecy against quantum attackers
    (CT2, SS2) = ML-KEM-1024.Encaps(IKK_B)               authenticates Bob post-quantum

    T  = SHA-512(everything the key depends on)
    SK = HKDF(F || DH1 || DH2 || DH3 || [DH4] || SS1 || SS2, info = label || T)

Only the real Bob can decapsulate CT2, so only he can derive SK: Bob is
authenticated against a quantum attacker from the very first message.

Bob receives the prefix, looks every prekey up by ID in his own store,
recomputes the same values and gets the same SK.
"""

from dataclasses import dataclass

from pqsignal.constants import (
    HANDSHAKE_F_PREFIX,
    HANDSHAKE_SALT,
    KEY_TYPE_PQ_LAST_RESORT_PREKEY,
    LABEL_HANDSHAKE,
    LABEL_TRANSCRIPT,
    PROTOCOL_VERSION,
    ROLE_INITIATOR,
    SESSION_KEY_SIZE,
)
from pqsignal.encoding import encode_fields, encode_uint32
from pqsignal.keys import (
    IdentityKeyPair,
    IdentityPublicKeys,
    OneTimePrekey,
    PqPrekey,
    PrekeyBundle,
    PrekeyStore,
    SignedPrekey,
    VerifiedBundle,
    check_replay,
    consume_one_time_prekeys,
    find_one_time_prekey,
    find_pq_prekey,
    find_signed_prekey,
    record_replay,
    verify_bundle,
)
from pqsignal.messages import InitialPrefix, serialize_identity
from pqsignal.primitives import dh, kem
from pqsignal.primitives.kdf import hkdf_sha512, sha256, sha512


@dataclass(frozen=True)
class AliceHandshake:
    """Everything Alice needs after the handshake to start her ratchet."""

    prefix: InitialPrefix
    session_key: bytes
    transcript_hash: bytes
    bob_identity: IdentityPublicKeys
    bob_signed_prekey_public: bytes


@dataclass(frozen=True)
class SelectedPrekeys:
    """Bob's private prekeys named by Alice's prefix."""

    signed_prekey: SignedPrekey
    one_time_prekey: OneTimePrekey | None
    pq_prekey: PqPrekey


@dataclass(frozen=True)
class BobHandshake:
    """Everything Bob needs after the handshake to start his ratchet."""

    prefix: InitialPrefix
    session_key: bytes
    transcript_hash: bytes
    signed_prekey: dh.X25519KeyPair


# ---------------------------------------------------------------------------
# Shared by both sides
# ---------------------------------------------------------------------------


def compute_prefix_id(prefix_bytes: bytes) -> bytes:
    """A short ID for an initial prefix, used to recognise Alice's repeated prefixes.

    Bob cannot use the transcript hash T for this: computing T needs the
    public keys of the one-time prekeys, which he deletes after the first
    message. Hashing the prefix bytes needs nothing from his key store.
    """
    return sha512(prefix_bytes)


def build_transcript_hash(
    prefix: InitialPrefix,
    bob_identity: IdentityPublicKeys,
    signed_prekey_public: bytes,
    one_time_prekey_public: bytes | None,
    pq_prekey_public: bytes,
) -> bytes:
    """T: a hash of everything the session key depends on.

    Each item has a job:
    * version and role stop downgrade and role confusion;
    * both full identities bind the session to exactly these two people;
    * the prekeys, their IDs and kinds stop key substitution;
    * an absent one-time prekey is an empty field, so "absent" and "present"
      can never be confused;
    * CT1, CT2 and the PQ public keys are included because ML-KEM's shared
      secret is not guaranteed to pin down the ciphertext and key that
      produced it.
    """
    return sha512(
        encode_fields(
            [
                LABEL_TRANSCRIPT,
                PROTOCOL_VERSION,
                ROLE_INITIATOR,
                serialize_identity(prefix.alice_identity),
                serialize_identity(bob_identity),
                signed_prekey_public,
                encode_uint32(prefix.signed_prekey_id),
                one_time_prekey_public if one_time_prekey_public is not None else b"",
                (
                    encode_uint32(prefix.one_time_prekey_id)
                    if prefix.one_time_prekey_id is not None
                    else b""
                ),
                prefix.pq_prekey_kind,
                pq_prekey_public,
                encode_uint32(prefix.pq_prekey_id),
                prefix.ephemeral_public_key,
                prefix.pq_prekey_ciphertext,
                prefix.identity_ciphertext,
            ]
        )
    )


def derive_session_key(
    dh_outputs: list[bytes], pq_prekey_secret: bytes, identity_secret: bytes, transcript_hash: bytes
) -> bytes:
    """SK = HKDF(F || DH1 || DH2 || DH3 || [DH4] || SS1 || SS2, info = label || T).

    HKDF over all the secrets together: the key stays secret as long as the
    attacker is missing even one of them. A quantum attacker can compute
    every DH value, but neither SS1 nor SS2.
    """
    return hkdf_sha512(
        salt=HANDSHAKE_SALT,
        ikm=HANDSHAKE_F_PREFIX + b"".join(dh_outputs) + pq_prekey_secret + identity_secret,
        info=LABEL_HANDSHAKE + transcript_hash,
        length=SESSION_KEY_SIZE,
    )


def compute_replay_digest(prefix: InitialPrefix) -> bytes:
    """The replay-table entry for an initial message: SHA-256(EK_A || CT1)."""
    return sha256(prefix.ephemeral_public_key + prefix.pq_prekey_ciphertext)


# ---------------------------------------------------------------------------
# Alice's side
# ---------------------------------------------------------------------------


def compute_alice_dh_outputs(
    identity: IdentityKeyPair, ephemeral: dh.X25519KeyPair, bundle: VerifiedBundle
) -> list[bytes]:
    """Compute DH1..DH4 from Alice's side (DH4 only if the bundle had a one-time prekey)."""
    dh_outputs = [
        dh.x25519_shared_secret(identity.dh.private_key, bundle.signed_prekey.public_key),  # DH1
        dh.x25519_shared_secret(ephemeral.private_key, bundle.identity.dh_public_key),  # DH2
        dh.x25519_shared_secret(ephemeral.private_key, bundle.signed_prekey.public_key),  # DH3
    ]
    if bundle.one_time_prekey is not None:
        dh_outputs.append(
            dh.x25519_shared_secret(ephemeral.private_key, bundle.one_time_prekey.public_key)
        )  # DH4
    return dh_outputs


def encapsulate_to_pq_prekey(bundle: VerifiedBundle) -> kem.MlKemEncapsulation:
    """(CT1, SS1): encapsulate to Bob's PQ prekey. Defeats harvest-now-decrypt-later."""
    return kem.ml_kem_encapsulate(kem.ML_KEM_1024, bundle.pq_prekey.public_key)


def encapsulate_to_bob_identity(bundle: VerifiedBundle) -> kem.MlKemEncapsulation:
    """(CT2, SS2): encapsulate to Bob's long-term ML-KEM identity key.

    Only the holder of IKK_B's private key can recover SS2, so only the real
    Bob can derive SK. This is what authenticates Bob post-quantum.
    """
    return kem.ml_kem_encapsulate(kem.ML_KEM_1024, bundle.identity.kem_public_key)


def start_handshake_as_alice(identity: IdentityKeyPair, bundle: PrekeyBundle) -> AliceHandshake:
    """Run Alice's whole handshake: verify the bundle, compute every secret, derive SK."""
    # Nothing from the server is used before every signature is checked.
    verified = verify_bundle(bundle)

    ephemeral = dh.generate_x25519_keypair()
    dh_outputs = compute_alice_dh_outputs(identity, ephemeral, verified)
    pq_prekey_encapsulation = encapsulate_to_pq_prekey(verified)
    identity_encapsulation = encapsulate_to_bob_identity(verified)

    prefix = InitialPrefix(
        alice_identity=identity.public,
        ephemeral_public_key=ephemeral.public_key,
        signed_prekey_id=verified.signed_prekey.key_id,
        one_time_prekey_id=(
            verified.one_time_prekey.key_id if verified.one_time_prekey is not None else None
        ),
        pq_prekey_kind=verified.pq_prekey.kind,
        pq_prekey_id=verified.pq_prekey.key_id,
        pq_prekey_ciphertext=pq_prekey_encapsulation.ciphertext,
        identity_ciphertext=identity_encapsulation.ciphertext,
    )
    transcript_hash = build_transcript_hash(
        prefix,
        verified.identity,
        verified.signed_prekey.public_key,
        verified.one_time_prekey.public_key if verified.one_time_prekey is not None else None,
        verified.pq_prekey.public_key,
    )
    session_key = derive_session_key(
        dh_outputs,
        pq_prekey_encapsulation.shared_secret,
        identity_encapsulation.shared_secret,
        transcript_hash,
    )
    # The ephemeral private key and the individual secrets go out of scope
    # here; only SK and T are kept.
    return AliceHandshake(
        prefix=prefix,
        session_key=session_key,
        transcript_hash=transcript_hash,
        bob_identity=verified.identity,
        bob_signed_prekey_public=verified.signed_prekey.public_key,
    )


# ---------------------------------------------------------------------------
# Bob's side
# ---------------------------------------------------------------------------


def select_prekeys_for_prefix(store: PrekeyStore, prefix: InitialPrefix) -> SelectedPrekeys:
    """Look up, in Bob's OWN store, every prekey the prefix names.

    Bob never uses public keys that Alice claims he published, only his own
    copies. Raises UnknownPrekeyError if an ID is unknown or already used.
    """
    return SelectedPrekeys(
        signed_prekey=find_signed_prekey(store, prefix.signed_prekey_id),
        one_time_prekey=(
            find_one_time_prekey(store, prefix.one_time_prekey_id)
            if prefix.one_time_prekey_id is not None
            else None
        ),
        pq_prekey=find_pq_prekey(store, prefix.pq_prekey_kind, prefix.pq_prekey_id),
    )


def check_replay_for_prefix(store: PrekeyStore, prefix: InitialPrefix) -> None:
    """Reject an initial message that already started a session with a last-resort prekey.

    One-time prekeys need no table: they are deleted after use, so a replay
    names an unknown ID.
    """
    if prefix.pq_prekey_kind == KEY_TYPE_PQ_LAST_RESORT_PREKEY:
        check_replay(store, prefix.pq_prekey_id, compute_replay_digest(prefix))


def compute_bob_dh_outputs(
    identity: IdentityKeyPair, selected: SelectedPrekeys, prefix: InitialPrefix
) -> list[bytes]:
    """Compute DH1..DH4 from Bob's side; they equal Alice's values."""
    alice_identity_key = prefix.alice_identity.dh_public_key
    ephemeral = prefix.ephemeral_public_key
    signed_private = selected.signed_prekey.keypair.private_key
    dh_outputs = [
        dh.x25519_shared_secret(signed_private, alice_identity_key),  # DH1
        dh.x25519_shared_secret(identity.dh.private_key, ephemeral),  # DH2
        dh.x25519_shared_secret(signed_private, ephemeral),  # DH3
    ]
    if selected.one_time_prekey is not None:
        dh_outputs.append(
            dh.x25519_shared_secret(selected.one_time_prekey.keypair.private_key, ephemeral)
        )  # DH4
    return dh_outputs


def decapsulate_pq_prekey_secret(selected: SelectedPrekeys, prefix: InitialPrefix) -> bytes:
    """SS1 = Decaps(Bob's PQ prekey, CT1)."""
    return kem.ml_kem_decapsulate(
        kem.ML_KEM_1024, selected.pq_prekey.keypair.decapsulation_key, prefix.pq_prekey_ciphertext
    )


def decapsulate_identity_secret(identity: IdentityKeyPair, prefix: InitialPrefix) -> bytes:
    """SS2 = Decaps(IKK_B, CT2). Only the real Bob can compute this."""
    return kem.ml_kem_decapsulate(
        kem.ML_KEM_1024, identity.kem.decapsulation_key, prefix.identity_ciphertext
    )


def accept_handshake_as_bob(
    identity: IdentityKeyPair, store: PrekeyStore, prefix: InitialPrefix
) -> BobHandshake:
    """Run Bob's whole handshake for a new prefix and derive the same SK as Alice.

    Nothing is deleted or recorded here. The caller calls
    consume_prekeys_after_success only once the first message has decrypted,
    so garbage that names Bob's prekey IDs cannot burn his one-time prekeys.
    """
    selected = select_prekeys_for_prefix(store, prefix)
    check_replay_for_prefix(store, prefix)

    dh_outputs = compute_bob_dh_outputs(identity, selected, prefix)
    pq_prekey_secret = decapsulate_pq_prekey_secret(selected, prefix)
    identity_secret = decapsulate_identity_secret(identity, prefix)

    # T is rebuilt from Bob's own stored public keys.
    transcript_hash = build_transcript_hash(
        prefix,
        identity.public,
        selected.signed_prekey.keypair.public_key,
        (
            selected.one_time_prekey.keypair.public_key
            if selected.one_time_prekey is not None
            else None
        ),
        selected.pq_prekey.keypair.encapsulation_key,
    )
    return BobHandshake(
        prefix=prefix,
        session_key=derive_session_key(
            dh_outputs, pq_prekey_secret, identity_secret, transcript_hash
        ),
        transcript_hash=transcript_hash,
        signed_prekey=selected.signed_prekey.keypair,
    )


def consume_prekeys_after_success(store: PrekeyStore, prefix: InitialPrefix) -> None:
    """After the first message decrypted: delete used one-time prekeys, or record the
    replay-table entry if the last-resort PQ prekey was used."""
    consume_one_time_prekeys(
        store, prefix.one_time_prekey_id, prefix.pq_prekey_kind, prefix.pq_prekey_id
    )
    if prefix.pq_prekey_kind == KEY_TYPE_PQ_LAST_RESORT_PREKEY:
        record_replay(store, prefix.pq_prekey_id, compute_replay_digest(prefix))
