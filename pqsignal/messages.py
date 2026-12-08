"""Wire formats: how keys, bundles and messages are turned into bytes and back.

Every structure is written with the canonical length-prefixed encoding, and
every parser is strict: it checks the field count, the version and the size
of every fixed-size field, and raises EncodingError (or
UnsupportedVersionError) for anything unexpected. Because encoding is
canonical and parsing is strict, serialize(parse(data)) == data.

Message layout on the wire:

    wire message   = [kind, prefix or empty, ratchet message]
    ratchet message = [header, ciphertext]
"""

from dataclasses import dataclass

from pqsignal.constants import (
    CONFIRMATION_TAG_SIZE,
    ED25519_PUBLIC_KEY_SIZE,
    ED25519_SIGNATURE_SIZE,
    MESSAGE_KIND_INITIAL,
    MESSAGE_KIND_NORMAL,
    ML_DSA_87_PUBLIC_KEY_SIZE,
    ML_DSA_87_SIGNATURE_SIZE,
    ML_KEM_768_CIPHERTEXT_SIZE,
    ML_KEM_768_ENCAPSULATION_KEY_SIZE,
    ML_KEM_1024_CIPHERTEXT_SIZE,
    ML_KEM_1024_ENCAPSULATION_KEY_SIZE,
    PROTOCOL_VERSION,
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
from pqsignal.errors import EncodingError, UnsupportedVersionError
from pqsignal.keys import (
    IdentityPublicKeys,
    OneTimePrekeyPublic,
    PqPrekeyPublic,
    PrekeyBundle,
    SignedPrekeyPublic,
)
from pqsignal.primitives.sig import HybridSignature, HybridSigningPublicKey

KIND_SIZE = 1


@dataclass(frozen=True)
class InitialPrefix:
    """What Alice attaches to her first messages so Bob can run the handshake.

    Bob looks every prekey up by ID in his own store; the prefix only names
    them.
    """

    alice_identity: IdentityPublicKeys
    ephemeral_public_key: bytes
    signed_prekey_id: int
    one_time_prekey_id: int | None
    pq_prekey_kind: bytes
    pq_prekey_id: int
    pq_prekey_ciphertext: bytes  # CT1: to Bob's PQ prekey
    identity_ciphertext: bytes  # CT2: to Bob's ML-KEM identity key


@dataclass(frozen=True)
class MessageHeader:
    """The readable (but authenticated) part of every ratchet message.

    * `kem_encapsulation_key`: the sender's current ML-KEM-768 ratchet key,
      in every message.
    * `kem_ciphertext`: the ML-KEM-768 ciphertext that started this chain,
      repeated in every message of the chain so a lost message does not
      stop the session from healing (absent only on Alice's first chain).
    * `identity_ciphertext` (CT3): only on Bob's first chain.
    * `confirmation_tag`: only on Alice's first chain after she received CT3.
    """

    ratchet_public_key: bytes
    kem_encapsulation_key: bytes
    kem_ciphertext: bytes | None
    previous_chain_length: int
    message_number: int
    identity_ciphertext: bytes | None = None
    confirmation_tag: bytes | None = None


@dataclass(frozen=True)
class RatchetMessage:
    """A header and the AES-GCM ciphertext it belongs to."""

    header: MessageHeader
    ciphertext: bytes


@dataclass(frozen=True)
class InitialMessage:
    """A first message: the handshake prefix plus a normal ratchet message."""

    prefix: InitialPrefix
    message: RatchetMessage


# ---------------------------------------------------------------------------
# Identities, prekeys and bundles
# ---------------------------------------------------------------------------


def serialize_identity(identity: IdentityPublicKeys) -> bytes:
    """Encode a public identity (used by the server, the prefix and the transcript)."""
    return encode_fields(
        [
            identity.user_id.encode(),
            identity.dh_public_key,
            identity.signing_public_key.ed25519_public_key,
            identity.signing_public_key.ml_dsa_public_key,
            identity.kem_public_key,
        ]
    )


def parse_identity(data: bytes) -> IdentityPublicKeys:
    """Decode a public identity, checking every key size."""
    user_id, dh_public, ed25519_public, ml_dsa_public, kem_public = decode_fields(data, 5)
    try:
        decoded_user_id = user_id.decode()
    except UnicodeDecodeError as error:
        raise EncodingError("user ID is not valid UTF-8") from error
    return IdentityPublicKeys(
        user_id=decoded_user_id,
        dh_public_key=require_length(dh_public, X25519_KEY_SIZE, "IK"),
        signing_public_key=HybridSigningPublicKey(
            ed25519_public_key=require_length(ed25519_public, ED25519_PUBLIC_KEY_SIZE, "IKS"),
            ml_dsa_public_key=require_length(ml_dsa_public, ML_DSA_87_PUBLIC_KEY_SIZE, "IKS"),
        ),
        kem_public_key=require_length(kem_public, ML_KEM_1024_ENCAPSULATION_KEY_SIZE, "IKK"),
    )


def _parse_hybrid_signature(ed25519_signature: bytes, ml_dsa_signature: bytes) -> HybridSignature:
    """Check both signature halves have the right size."""
    return HybridSignature(
        ed25519_signature=require_length(ed25519_signature, ED25519_SIGNATURE_SIZE, "signature"),
        ml_dsa_signature=require_length(ml_dsa_signature, ML_DSA_87_SIGNATURE_SIZE, "signature"),
    )


def serialize_signed_prekey(prekey: SignedPrekeyPublic) -> bytes:
    """Encode a signed prekey as the blob the server stores."""
    return encode_fields(
        [
            encode_uint32(prekey.key_id),
            prekey.public_key,
            prekey.signature.ed25519_signature,
            prekey.signature.ml_dsa_signature,
        ]
    )


def parse_signed_prekey(data: bytes) -> SignedPrekeyPublic:
    """Decode a signed prekey blob."""
    key_id, public_key, ed25519_signature, ml_dsa_signature = decode_fields(data, 4)
    return SignedPrekeyPublic(
        key_id=decode_uint32(key_id),
        public_key=require_length(public_key, X25519_KEY_SIZE, "SPK"),
        signature=_parse_hybrid_signature(ed25519_signature, ml_dsa_signature),
    )


def serialize_one_time_prekey(prekey: OneTimePrekeyPublic) -> bytes:
    """Encode a one-time prekey as the blob the server stores."""
    return encode_fields([encode_uint32(prekey.key_id), prekey.public_key])


def parse_one_time_prekey(data: bytes) -> OneTimePrekeyPublic:
    """Decode a one-time prekey blob."""
    key_id, public_key = decode_fields(data, 2)
    return OneTimePrekeyPublic(
        key_id=decode_uint32(key_id),
        public_key=require_length(public_key, X25519_KEY_SIZE, "OPK"),
    )


def serialize_pq_prekey(prekey: PqPrekeyPublic) -> bytes:
    """Encode an ML-KEM prekey (one-time or last resort) as the blob the server stores."""
    return encode_fields(
        [
            prekey.kind,
            encode_uint32(prekey.key_id),
            prekey.public_key,
            prekey.signature.ed25519_signature,
            prekey.signature.ml_dsa_signature,
        ]
    )


def parse_pq_prekey(data: bytes) -> PqPrekeyPublic:
    """Decode an ML-KEM prekey blob."""
    kind, key_id, public_key, ed25519_signature, ml_dsa_signature = decode_fields(data, 5)
    return PqPrekeyPublic(
        key_id=decode_uint32(key_id),
        kind=require_length(kind, KIND_SIZE, "PQ prekey kind"),
        public_key=require_length(public_key, ML_KEM_1024_ENCAPSULATION_KEY_SIZE, "PQ prekey"),
        signature=_parse_hybrid_signature(ed25519_signature, ml_dsa_signature),
    )


def parse_bundle(
    identity: bytes,
    signed_prekey: bytes,
    one_time_prekey: bytes | None,
    pq_prekey: bytes | None,
) -> PrekeyBundle:
    """Rebuild a bundle from the blobs the server hands out (still unverified)."""
    return PrekeyBundle(
        identity=parse_identity(identity),
        signed_prekey=parse_signed_prekey(signed_prekey),
        one_time_prekey=(
            parse_one_time_prekey(one_time_prekey) if one_time_prekey is not None else None
        ),
        pq_prekey=parse_pq_prekey(pq_prekey) if pq_prekey is not None else None,
    )


# ---------------------------------------------------------------------------
# Prefix and header
# ---------------------------------------------------------------------------


def serialize_prefix(prefix: InitialPrefix) -> bytes:
    """Encode the handshake prefix. An absent one-time prekey ID is an empty field."""
    return encode_fields(
        [
            PROTOCOL_VERSION,
            serialize_identity(prefix.alice_identity),
            prefix.ephemeral_public_key,
            encode_uint32(prefix.signed_prekey_id),
            (
                encode_uint32(prefix.one_time_prekey_id)
                if prefix.one_time_prekey_id is not None
                else b""
            ),
            prefix.pq_prekey_kind,
            encode_uint32(prefix.pq_prekey_id),
            prefix.pq_prekey_ciphertext,
            prefix.identity_ciphertext,
        ]
    )


def _check_version(version: bytes) -> None:
    """Reject anything that is not exactly our protocol version."""
    if version != PROTOCOL_VERSION:
        raise UnsupportedVersionError(f"unsupported protocol version {version.hex()}")


def parse_prefix(data: bytes) -> InitialPrefix:
    """Decode a handshake prefix, checking the version and every size."""
    (
        version,
        identity,
        ephemeral,
        signed_prekey_id,
        one_time_prekey_id,
        pq_kind,
        pq_id,
        pq_ciphertext,
        identity_ciphertext,
    ) = decode_fields(data, 9)
    _check_version(version)
    optional_one_time = require_optional_length(one_time_prekey_id, UINT32_SIZE, "OPK ID")
    return InitialPrefix(
        alice_identity=parse_identity(identity),
        ephemeral_public_key=require_length(ephemeral, X25519_KEY_SIZE, "EK"),
        signed_prekey_id=decode_uint32(signed_prekey_id),
        one_time_prekey_id=(
            decode_uint32(optional_one_time) if optional_one_time is not None else None
        ),
        pq_prekey_kind=require_length(pq_kind, KIND_SIZE, "PQ prekey kind"),
        pq_prekey_id=decode_uint32(pq_id),
        pq_prekey_ciphertext=require_length(pq_ciphertext, ML_KEM_1024_CIPHERTEXT_SIZE, "CT1"),
        identity_ciphertext=require_length(identity_ciphertext, ML_KEM_1024_CIPHERTEXT_SIZE, "CT2"),
    )


def serialize_header(header: MessageHeader) -> bytes:
    """Encode a message header. These exact bytes are authenticated by AES-GCM.

    Optional fields that are absent are written as empty fields.
    """
    return encode_fields(
        [
            PROTOCOL_VERSION,
            header.ratchet_public_key,
            header.kem_encapsulation_key,
            header.kem_ciphertext if header.kem_ciphertext is not None else b"",
            encode_uint32(header.previous_chain_length),
            encode_uint32(header.message_number),
            header.identity_ciphertext if header.identity_ciphertext is not None else b"",
            header.confirmation_tag if header.confirmation_tag is not None else b"",
        ]
    )


def parse_header(data: bytes) -> MessageHeader:
    """Decode a message header, checking the version and every size."""
    (
        version,
        ratchet_public_key,
        kem_encapsulation_key,
        kem_ciphertext,
        previous_chain_length,
        message_number,
        identity_ciphertext,
        confirmation_tag,
    ) = decode_fields(data, 8)
    _check_version(version)
    return MessageHeader(
        ratchet_public_key=require_length(ratchet_public_key, X25519_KEY_SIZE, "ratchet key"),
        kem_encapsulation_key=require_length(
            kem_encapsulation_key, ML_KEM_768_ENCAPSULATION_KEY_SIZE, "KEM ratchet key"
        ),
        kem_ciphertext=require_optional_length(
            kem_ciphertext, ML_KEM_768_CIPHERTEXT_SIZE, "KEM ratchet ciphertext"
        ),
        previous_chain_length=decode_uint32(previous_chain_length),
        message_number=decode_uint32(message_number),
        identity_ciphertext=require_optional_length(
            identity_ciphertext, ML_KEM_1024_CIPHERTEXT_SIZE, "CT3"
        ),
        confirmation_tag=require_optional_length(
            confirmation_tag, CONFIRMATION_TAG_SIZE, "confirmation tag"
        ),
    )


# ---------------------------------------------------------------------------
# Whole messages
# ---------------------------------------------------------------------------


def serialize_ratchet_message(message: RatchetMessage) -> bytes:
    """Encode a header and its ciphertext."""
    return encode_fields([serialize_header(message.header), message.ciphertext])


def parse_ratchet_message(data: bytes) -> RatchetMessage:
    """Decode a header and its ciphertext."""
    header, ciphertext = decode_fields(data, 2)
    return RatchetMessage(header=parse_header(header), ciphertext=ciphertext)


def serialize_wire_message(message: InitialMessage | RatchetMessage) -> bytes:
    """Encode a message for the server, marking whether it carries a handshake prefix."""
    if isinstance(message, InitialMessage):
        return encode_fields(
            [
                MESSAGE_KIND_INITIAL,
                serialize_prefix(message.prefix),
                serialize_ratchet_message(message.message),
            ]
        )
    return encode_fields([MESSAGE_KIND_NORMAL, b"", serialize_ratchet_message(message)])


def parse_wire_message(data: bytes) -> InitialMessage | RatchetMessage:
    """Decode a message from the server into an InitialMessage or a RatchetMessage."""
    kind, prefix, ratchet_message = decode_fields(data, 3)
    if kind == MESSAGE_KIND_INITIAL:
        return InitialMessage(
            prefix=parse_prefix(prefix), message=parse_ratchet_message(ratchet_message)
        )
    if kind == MESSAGE_KIND_NORMAL and prefix == b"":
        return parse_ratchet_message(ratchet_message)
    raise EncodingError("unknown message kind")


def encode_plaintext(content_type: bytes, body: bytes) -> bytes:
    """Put the content type (text or control) inside the encrypted part."""
    return encode_fields([content_type, body])


def parse_plaintext(data: bytes) -> tuple[bytes, bytes]:
    """Split a decrypted plaintext into (content type, body)."""
    content_type, body = decode_fields(data, 2)
    return content_type, body
