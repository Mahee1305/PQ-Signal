"""Identity keys, prekeys, prekey signatures, bundles and Bob's prekey store.

Every user has three long-term identity keys:

* IK  (X25519)       classical authentication in the handshake
* IKS (Ed25519 and ML-DSA-87, together)  signs prekeys, and nothing else
* IKK (ML-KEM-1024)  post-quantum authentication in the handshake

Bob also publishes prekeys so Alice can start a session while he is offline:

* SPK    X25519 signed prekey, replaced on a schedule
* OPK    X25519 one-time prekeys, unsigned, each used once
* PQSPK  ML-KEM-1024 "last resort" prekey, signed, replaced on a schedule
* PQOPK  ML-KEM-1024 one-time prekeys, signed, each used once
"""

from dataclasses import dataclass, field

from pqsignal.constants import (
    KEY_TYPE_PQ_LAST_RESORT_PREKEY,
    KEY_TYPE_PQ_ONE_TIME_PREKEY,
    KEY_TYPE_SIGNED_PREKEY,
    LABEL_PREKEY_SIGNATURE,
    ONE_TIME_PREKEY_BATCH,
    PQ_ONE_TIME_PREKEY_BATCH,
    SIGNED_PREKEY_GRACE_SECONDS,
    SIGNED_PREKEY_ROTATION_SECONDS,
)
from pqsignal.encoding import encode_fields, encode_uint32
from pqsignal.errors import DowngradeError, ReplayError, SignatureError, UnknownPrekeyError
from pqsignal.primitives import dh, kem, sig

PQ_PREKEY_KINDS = (KEY_TYPE_PQ_LAST_RESORT_PREKEY, KEY_TYPE_PQ_ONE_TIME_PREKEY)

# ---------------------------------------------------------------------------
# Public data (what other users see)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class IdentityPublicKeys:
    """A user's public identity: the three public identity keys and the user ID."""

    user_id: str
    dh_public_key: bytes
    signing_public_key: sig.HybridSigningPublicKey
    kem_public_key: bytes


@dataclass(frozen=True)
class SignedPrekeyPublic:
    """The public half of an X25519 signed prekey, with its hybrid signature."""

    key_id: int
    public_key: bytes
    signature: sig.HybridSignature


@dataclass(frozen=True)
class OneTimePrekeyPublic:
    """The public half of an X25519 one-time prekey (unsigned)."""

    key_id: int
    public_key: bytes


@dataclass(frozen=True)
class PqPrekeyPublic:
    """The public half of an ML-KEM-1024 prekey, with its hybrid signature.

    `kind` says whether it is a one-time prekey or the last-resort one; the
    kind is covered by the signature.
    """

    key_id: int
    kind: bytes
    public_key: bytes
    signature: sig.HybridSignature


@dataclass(frozen=True)
class PrekeyBundle:
    """What the server hands Alice. Nothing in it is trusted until verified."""

    identity: IdentityPublicKeys
    signed_prekey: SignedPrekeyPublic
    one_time_prekey: OneTimePrekeyPublic | None
    pq_prekey: PqPrekeyPublic | None


@dataclass(frozen=True)
class VerifiedBundle:
    """A bundle whose signatures have been checked and whose PQ prekey is present."""

    identity: IdentityPublicKeys
    signed_prekey: SignedPrekeyPublic
    one_time_prekey: OneTimePrekeyPublic | None
    pq_prekey: PqPrekeyPublic


# ---------------------------------------------------------------------------
# Private data (kept on the user's own device)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class IdentityKeyPair:
    """A user's long-term private identity keys."""

    user_id: str
    dh: dh.X25519KeyPair
    signing: sig.HybridSigningKeyPair
    kem: kem.MlKemKeyPair

    @property
    def public(self) -> IdentityPublicKeys:
        """The public identity that other users see and verify."""
        return IdentityPublicKeys(
            user_id=self.user_id,
            dh_public_key=self.dh.public_key,
            signing_public_key=self.signing.public_key,
            kem_public_key=self.kem.encapsulation_key,
        )


@dataclass(frozen=True)
class SignedPrekey:
    """A private X25519 signed prekey and when it was created."""

    key_id: int
    keypair: dh.X25519KeyPair
    signature: sig.HybridSignature
    created_at: float

    @property
    def public(self) -> SignedPrekeyPublic:
        """The part that is uploaded to the server."""
        return SignedPrekeyPublic(self.key_id, self.keypair.public_key, self.signature)


@dataclass(frozen=True)
class OneTimePrekey:
    """A private X25519 one-time prekey."""

    key_id: int
    keypair: dh.X25519KeyPair

    @property
    def public(self) -> OneTimePrekeyPublic:
        """The part that is uploaded to the server."""
        return OneTimePrekeyPublic(self.key_id, self.keypair.public_key)


@dataclass(frozen=True)
class PqPrekey:
    """A private ML-KEM-1024 prekey (one-time or last resort)."""

    key_id: int
    kind: bytes
    keypair: kem.MlKemKeyPair
    signature: sig.HybridSignature
    created_at: float

    @property
    def public(self) -> PqPrekeyPublic:
        """The part that is uploaded to the server."""
        return PqPrekeyPublic(
            self.key_id, self.kind, self.keypair.encapsulation_key, self.signature
        )


@dataclass
class LastResortEntry:
    """A last-resort PQ prekey together with its own replay table.

    The table holds a hash of every initial message that used this key, and
    is deleted together with the key.
    """

    prekey: PqPrekey
    replay_digests: set[bytes] = field(default_factory=set)


@dataclass
class PrekeyStore:
    """Bob's private prekeys, looked up by the IDs that Alice's prefix names.
    """

    signed_prekeys: dict[int, SignedPrekey]
    current_signed_prekey_id: int
    one_time_prekeys: dict[int, OneTimePrekey]
    last_resort_prekeys: dict[int, LastResortEntry]
    current_last_resort_prekey_id: int
    pq_one_time_prekeys: dict[int, PqPrekey]
    next_key_id: int
    last_rotation_at: float
    retired_at: dict[int, float] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Generating keys
# ---------------------------------------------------------------------------


def generate_identity(user_id: str) -> IdentityKeyPair:
    """Create a user's three long-term identity keys."""
    return IdentityKeyPair(
        user_id=user_id,
        dh=dh.generate_x25519_keypair(),
        signing=sig.generate_hybrid_signing_keypair(),
        kem=kem.generate_ml_kem_keypair(kem.ML_KEM_1024),
    )


def build_prekey_signature_message(
    signing_public_key: sig.HybridSigningPublicKey,
    key_type: bytes,
    key_id: int,
    prekey_public: bytes,
) -> bytes:
    """The exact bytes a prekey signature covers.

    * the label keeps prekey signatures separate from any other signature;
    * both signing public keys tie the two signature halves together;
    * the key type stops a signature on one kind of key being reused for another;
    * the ID and the key itself are what is being vouched for.
    """
    return encode_fields(
        [
            LABEL_PREKEY_SIGNATURE,
            signing_public_key.ed25519_public_key,
            signing_public_key.ml_dsa_public_key,
            key_type,
            encode_uint32(key_id),
            prekey_public,
        ]
    )


def sign_prekey(
    identity: IdentityKeyPair, key_type: bytes, key_id: int, prekey_public: bytes
) -> sig.HybridSignature:
    """Sign a prekey with the identity's hybrid signing key."""
    message = build_prekey_signature_message(
        identity.signing.public_key, key_type, key_id, prekey_public
    )
    return sig.hybrid_sign(identity.signing, message)


def verify_prekey_signature(
    signing_public_key: sig.HybridSigningPublicKey,
    key_type: bytes,
    key_id: int,
    prekey_public: bytes,
    signature: sig.HybridSignature,
) -> None:
    """Check a prekey's hybrid signature. Raises SignatureError unless both halves verify."""
    message = build_prekey_signature_message(signing_public_key, key_type, key_id, prekey_public)
    sig.hybrid_verify(signing_public_key, message, signature)


def generate_signed_prekey(identity: IdentityKeyPair, key_id: int, now: float) -> SignedPrekey:
    """Create and sign a new X25519 signed prekey."""
    keypair = dh.generate_x25519_keypair()
    signature = sign_prekey(identity, KEY_TYPE_SIGNED_PREKEY, key_id, keypair.public_key)
    return SignedPrekey(key_id=key_id, keypair=keypair, signature=signature, created_at=now)


def generate_one_time_prekeys(start_id: int, count: int) -> list[OneTimePrekey]:
    """Create `count` unsigned X25519 one-time prekeys with consecutive IDs."""
    return [
        OneTimePrekey(key_id=start_id + offset, keypair=dh.generate_x25519_keypair())
        for offset in range(count)
    ]


def _generate_pq_prekey(
    identity: IdentityKeyPair, kind: bytes, key_id: int, now: float
) -> PqPrekey:
    """Create and sign one ML-KEM-1024 prekey of the given kind."""
    keypair = kem.generate_ml_kem_keypair(kem.ML_KEM_1024)
    signature = sign_prekey(identity, kind, key_id, keypair.encapsulation_key)
    return PqPrekey(key_id=key_id, kind=kind, keypair=keypair, signature=signature, created_at=now)


def generate_pq_last_resort_prekey(identity: IdentityKeyPair, key_id: int, now: float) -> PqPrekey:
    """Create the signed, reusable ML-KEM prekey used when one-time ones run out."""
    return _generate_pq_prekey(identity, KEY_TYPE_PQ_LAST_RESORT_PREKEY, key_id, now)


def generate_pq_one_time_prekeys(
    identity: IdentityKeyPair, start_id: int, count: int, now: float
) -> list[PqPrekey]:
    """Create `count` signed ML-KEM one-time prekeys with consecutive IDs."""
    return [
        _generate_pq_prekey(identity, KEY_TYPE_PQ_ONE_TIME_PREKEY, start_id + offset, now)
        for offset in range(count)
    ]


# ---------------------------------------------------------------------------
# Verifying a bundle (Alice's side)
# ---------------------------------------------------------------------------


def verify_bundle(bundle: PrekeyBundle) -> VerifiedBundle:
    """Check everything in a bundle before Alice uses any of it.

    * The signed prekey's hybrid signature must fully verify.
    * A PQ prekey MUST be present. Without one, a malicious server could
      silently downgrade the session to classical X3DH, so we refuse.
    * The PQ prekey's kind must be a PQ kind, and its signature must verify.
    * Every ML-KEM public key must pass the FIPS 203 validity check.

    Raises SignatureError, DowngradeError or InvalidKeyError.
    """
    identity = bundle.identity
    verify_prekey_signature(
        identity.signing_public_key,
        KEY_TYPE_SIGNED_PREKEY,
        bundle.signed_prekey.key_id,
        bundle.signed_prekey.public_key,
        bundle.signed_prekey.signature,
    )

    pq_prekey = bundle.pq_prekey
    if pq_prekey is None:
        raise DowngradeError("bundle has no post-quantum prekey; refusing to continue")
    if pq_prekey.kind not in PQ_PREKEY_KINDS:
        raise SignatureError("bundle's PQ prekey has an unknown kind")
    verify_prekey_signature(
        identity.signing_public_key,
        pq_prekey.kind,
        pq_prekey.key_id,
        pq_prekey.public_key,
        pq_prekey.signature,
    )

    kem.validate_encapsulation_key(kem.ML_KEM_1024, pq_prekey.public_key)
    kem.validate_encapsulation_key(kem.ML_KEM_1024, identity.kem_public_key)
    return VerifiedBundle(
        identity=identity,
        signed_prekey=bundle.signed_prekey,
        one_time_prekey=bundle.one_time_prekey,
        pq_prekey=pq_prekey,
    )


# ---------------------------------------------------------------------------
# Bob's prekey store
# ---------------------------------------------------------------------------


def new_prekey_store(
    identity: IdentityKeyPair,
    now: float,
    one_time_count: int = ONE_TIME_PREKEY_BATCH,
    pq_one_time_count: int = PQ_ONE_TIME_PREKEY_BATCH,
) -> PrekeyStore:
    """Create a fresh store with one signed prekey, one last-resort prekey and batches
    of one-time prekeys. Every key gets a unique ID from one shared counter."""
    signed = generate_signed_prekey(identity, key_id=0, now=now)
    last_resort = generate_pq_last_resort_prekey(identity, key_id=1, now=now)
    store = PrekeyStore(
        signed_prekeys={signed.key_id: signed},
        current_signed_prekey_id=signed.key_id,
        one_time_prekeys={},
        last_resort_prekeys={last_resort.key_id: LastResortEntry(prekey=last_resort)},
        current_last_resort_prekey_id=last_resort.key_id,
        pq_one_time_prekeys={},
        next_key_id=2,
        last_rotation_at=now,
    )
    add_one_time_prekeys(store, identity, one_time_count, pq_one_time_count, now)
    return store


def add_one_time_prekeys(
    store: PrekeyStore, identity: IdentityKeyPair, count: int, pq_count: int, now: float
) -> tuple[list[OneTimePrekey], list[PqPrekey]]:
    """Generate more one-time prekeys of both kinds; returns them so they can be uploaded."""
    one_time = generate_one_time_prekeys(store.next_key_id, count)
    store.next_key_id += count
    pq_one_time = generate_pq_one_time_prekeys(identity, store.next_key_id, pq_count, now)
    store.next_key_id += pq_count
    for prekey in one_time:
        store.one_time_prekeys[prekey.key_id] = prekey
    for pq_prekey in pq_one_time:
        store.pq_one_time_prekeys[pq_prekey.key_id] = pq_prekey
    return one_time, pq_one_time


def current_signed_prekey(store: PrekeyStore) -> SignedPrekey:
    """The signed prekey currently published on the server."""
    return store.signed_prekeys[store.current_signed_prekey_id]


def current_last_resort_prekey(store: PrekeyStore) -> PqPrekey:
    """The last-resort PQ prekey currently published on the server."""
    return store.last_resort_prekeys[store.current_last_resort_prekey_id].prekey


def find_signed_prekey(store: PrekeyStore, key_id: int) -> SignedPrekey:
    """Look up a signed prekey (current or still in its grace period) by ID."""
    prekey = store.signed_prekeys.get(key_id)
    if prekey is None:
        raise UnknownPrekeyError(f"no signed prekey with ID {key_id}")
    return prekey


def find_one_time_prekey(store: PrekeyStore, key_id: int) -> OneTimePrekey:
    """Look up an unused X25519 one-time prekey by ID."""
    prekey = store.one_time_prekeys.get(key_id)
    if prekey is None:
        raise UnknownPrekeyError(f"no unused one-time prekey with ID {key_id}")
    return prekey


def find_pq_prekey(store: PrekeyStore, kind: bytes, key_id: int) -> PqPrekey:
    """Look up an ML-KEM prekey of the given kind by ID."""
    if kind == KEY_TYPE_PQ_ONE_TIME_PREKEY:
        pq_prekey = store.pq_one_time_prekeys.get(key_id)
        if pq_prekey is None:
            raise UnknownPrekeyError(f"no unused PQ one-time prekey with ID {key_id}")
        return pq_prekey
    if kind == KEY_TYPE_PQ_LAST_RESORT_PREKEY:
        entry = store.last_resort_prekeys.get(key_id)
        if entry is None:
            raise UnknownPrekeyError(f"no last-resort PQ prekey with ID {key_id}")
        return entry.prekey
    raise UnknownPrekeyError("unknown PQ prekey kind")


def consume_one_time_prekeys(
    store: PrekeyStore, one_time_prekey_id: int | None, pq_prekey_kind: bytes, pq_prekey_id: int
) -> None:
    """Delete the one-time prekeys a successful handshake used.

    Once deleted, a replay of the same initial message names unknown IDs and
    is rejected, and a later theft of Bob's device cannot reveal these keys
    (forward secrecy).
    """
    if one_time_prekey_id is not None:
        store.one_time_prekeys.pop(one_time_prekey_id, None)
    if pq_prekey_kind == KEY_TYPE_PQ_ONE_TIME_PREKEY:
        store.pq_one_time_prekeys.pop(pq_prekey_id, None)


def check_replay(store: PrekeyStore, pq_prekey_id: int, replay_digest: bytes) -> None:
    """Raise ReplayError if this last-resort prekey has already seen this initial message."""
    entry = store.last_resort_prekeys.get(pq_prekey_id)
    if entry is None:
        raise UnknownPrekeyError(f"no last-resort PQ prekey with ID {pq_prekey_id}")
    if replay_digest in entry.replay_digests:
        raise ReplayError("this initial message was already used to start a session")


def record_replay(store: PrekeyStore, pq_prekey_id: int, replay_digest: bytes) -> None:
    """Remember an initial message that used a last-resort prekey."""
    store.last_resort_prekeys[pq_prekey_id].replay_digests.add(replay_digest)


def rotate_signed_prekeys(store: PrekeyStore, identity: IdentityKeyPair, now: float) -> bool:
    """Replace the signed prekey and last-resort prekey if the rotation period has passed.

    The old keys are not deleted yet: messages already on their way may
    still use them. They are marked as retired and deleted after the grace
    period by expire_old_signed_prekeys. Returns True if a rotation happened.
    """
    if now - store.last_rotation_at < SIGNED_PREKEY_ROTATION_SECONDS:
        return False

    store.retired_at[store.current_signed_prekey_id] = now
    store.retired_at[store.current_last_resort_prekey_id] = now

    new_signed = generate_signed_prekey(identity, store.next_key_id, now)
    new_last_resort = generate_pq_last_resort_prekey(identity, store.next_key_id + 1, now)
    store.next_key_id += 2

    store.signed_prekeys[new_signed.key_id] = new_signed
    store.current_signed_prekey_id = new_signed.key_id
    store.last_resort_prekeys[new_last_resort.key_id] = LastResortEntry(prekey=new_last_resort)
    store.current_last_resort_prekey_id = new_last_resort.key_id
    store.last_rotation_at = now
    return True


def expire_old_signed_prekeys(store: PrekeyStore, now: float) -> None:
    """Delete retired signed and last-resort prekeys whose grace period is over.

    A last-resort prekey's replay table is deleted together with the key:
    once the private key is gone, a replayed message cannot be decrypted at
    all, so the table is no longer needed.
    """
    expired = [
        key_id
        for key_id, retired in store.retired_at.items()
        if now - retired >= SIGNED_PREKEY_GRACE_SECONDS
    ]
    for key_id in expired:
        store.signed_prekeys.pop(key_id, None)
        store.last_resort_prekeys.pop(key_id, None)
        del store.retired_at[key_id]
