"""Every size, label and protocol parameter used by PQ-Signal.

Keeping all of them in one file means the whole "vocabulary" of the protocol
can be reviewed in one place, and changing a parameter never requires hunting
for a magic number somewhere else in the code.
"""

from typing import Final

# ---------------------------------------------------------------------------
# Protocol versions
# ---------------------------------------------------------------------------

# Version byte carried in every message and hashed into the transcript, so a
# message built under another version can never be accepted as this one.
PROTOCOL_VERSION: Final = b"\x01"

# Version byte of the classical (PQ-off) variant that only the attack
# simulator uses. The real protocol rejects it.
CLASSICAL_PROTOCOL_VERSION: Final = b"\x00"

# ---------------------------------------------------------------------------
# Primitive algorithm names (as liboqs spells them)
# ---------------------------------------------------------------------------

ML_KEM_768_NAME: Final = "ML-KEM-768"
ML_KEM_1024_NAME: Final = "ML-KEM-1024"
ML_DSA_87_NAME: Final = "ML-DSA-87"

# ---------------------------------------------------------------------------
# Primitive sizes in bytes (from RFC 7748, RFC 8032, FIPS 203 and FIPS 204)
# ---------------------------------------------------------------------------

X25519_KEY_SIZE: Final = 32

ED25519_PRIVATE_KEY_SIZE: Final = 32
ED25519_PUBLIC_KEY_SIZE: Final = 32
ED25519_SIGNATURE_SIZE: Final = 64

ML_DSA_87_PUBLIC_KEY_SIZE: Final = 2592
ML_DSA_87_PRIVATE_KEY_SIZE: Final = 4896
ML_DSA_87_SIGNATURE_SIZE: Final = 4627

ML_KEM_768_ENCAPSULATION_KEY_SIZE: Final = 1184
ML_KEM_768_DECAPSULATION_KEY_SIZE: Final = 2400
ML_KEM_768_CIPHERTEXT_SIZE: Final = 1088
ML_KEM_768_RANK: Final = 3

ML_KEM_1024_ENCAPSULATION_KEY_SIZE: Final = 1568
ML_KEM_1024_DECAPSULATION_KEY_SIZE: Final = 3168
ML_KEM_1024_CIPHERTEXT_SIZE: Final = 1568
ML_KEM_1024_RANK: Final = 4

ML_KEM_SHARED_SECRET_SIZE: Final = 32
ML_KEM_KEYPAIR_SEED_SIZE: Final = 64

# Values needed to check an ML-KEM encapsulation key the way FIPS 203 asks:
# every 12-bit coefficient must be smaller than the modulus q.
ML_KEM_MODULUS: Final = 3329
ML_KEM_COEFFICIENTS_PER_POLYNOMIAL: Final = 256
ML_KEM_ENCODED_POLYNOMIAL_SIZE: Final = 384  # 256 coefficients x 12 bits / 8
ML_KEM_PUBLIC_SEED_SIZE: Final = 32

SHA512_OUTPUT_SIZE: Final = 64
SHA256_OUTPUT_SIZE: Final = 32

AES_256_KEY_SIZE: Final = 32
AES_GCM_NONCE_SIZE: Final = 12
AES_GCM_TAG_SIZE: Final = 16

# ---------------------------------------------------------------------------
# Sizes of the keys our protocol derives
# ---------------------------------------------------------------------------

SESSION_KEY_SIZE: Final = 32
ROOT_KEY_SIZE: Final = 32
CHAIN_KEY_SIZE: Final = 32
MESSAGE_KEY_SIZE: Final = 32
CONFIRMATION_KEY_SIZE: Final = 32
CONFIRMATION_TAG_SIZE: Final = 64

# HKDF salt for the handshake: a string of zero bytes as long as the hash
# output, exactly as the X3DH and PQXDH specifications use.
HANDSHAKE_SALT: Final = bytes(SHA512_OUTPUT_SIZE)

# 32 bytes of 0xFF placed before the handshake secrets, as in X3DH/PQXDH.
HANDSHAKE_F_PREFIX: Final = b"\xff" * 32

# Inputs to HMAC that advance a chain key (the Double Ratchet's choices).
CHAIN_MESSAGE_KEY_INPUT: Final = b"\x01"
CHAIN_NEXT_KEY_INPUT: Final = b"\x02"

# ---------------------------------------------------------------------------
# Domain-separation labels. Every label is unique, so an output made for one
# purpose can never be reused for another.
# ---------------------------------------------------------------------------

LABEL_TRANSCRIPT: Final = b"PQSignal-v1 transcript"
LABEL_HANDSHAKE: Final = b"PQSignal-v1 handshake"
LABEL_ROOT_ALICE_FIRST: Final = b"PQSignal-v1 root alice-first"
LABEL_ROOT_BOB_FIRST: Final = b"PQSignal-v1 root bob-first"
LABEL_ROOT: Final = b"PQSignal-v1 root"
LABEL_MESSAGE_KEYS: Final = b"PQSignal-v1 message keys"
LABEL_PREKEY_SIGNATURE: Final = b"PQSignal-v1 prekey signature"
LABEL_CONFIRM: Final = b"PQSignal-v1 confirm"
LABEL_FINGERPRINT: Final = b"PQSignal-v1 fingerprint"
LABEL_SAFETY_QR: Final = b"PQSignal-v1 safety qr"
LABEL_PROTECTED_STATE: Final = b"PQSignal-v1 protected state"

# Labels of the classical (PQ-off) variant used only by the simulator.
LABEL_CLASSICAL_TRANSCRIPT: Final = b"PQSignal-classical transcript"
LABEL_CLASSICAL_HANDSHAKE: Final = b"PQSignal-classical handshake"
LABEL_CLASSICAL_ROOT: Final = b"PQSignal-classical root"
LABEL_CLASSICAL_MESSAGE_KEYS: Final = b"PQSignal-classical message keys"
LABEL_CLASSICAL_PREKEY_SIGNATURE: Final = b"PQSignal-classical prekey signature"

# Role marker hashed into the transcript, so the two parties' views of a
# session can never be swapped.
ROLE_INITIATOR: Final = b"initiator"

ALL_LABELS: Final = (
    LABEL_TRANSCRIPT,
    LABEL_HANDSHAKE,
    LABEL_ROOT_ALICE_FIRST,
    LABEL_ROOT_BOB_FIRST,
    LABEL_ROOT,
    LABEL_MESSAGE_KEYS,
    LABEL_PREKEY_SIGNATURE,
    LABEL_CONFIRM,
    LABEL_FINGERPRINT,
    LABEL_SAFETY_QR,
    LABEL_PROTECTED_STATE,
    LABEL_CLASSICAL_TRANSCRIPT,
    LABEL_CLASSICAL_HANDSHAKE,
    LABEL_CLASSICAL_ROOT,
    LABEL_CLASSICAL_MESSAGE_KEYS,
    LABEL_CLASSICAL_PREKEY_SIGNATURE,
)

# ---------------------------------------------------------------------------
# Type bytes
# ---------------------------------------------------------------------------

# Which kind of prekey a signature or a bundle entry refers to. Signing the
# type stops a signature on one kind of key being reused for another kind.
KEY_TYPE_SIGNED_PREKEY: Final = b"\x01"
KEY_TYPE_PQ_LAST_RESORT_PREKEY: Final = b"\x02"
KEY_TYPE_PQ_ONE_TIME_PREKEY: Final = b"\x03"

# Outer message kinds: a first message (with the handshake prefix) or a
# normal ratchet message.
MESSAGE_KIND_INITIAL: Final = b"\x01"
MESSAGE_KIND_NORMAL: Final = b"\x02"

# First byte of every plaintext: a user's text or an automatic control
# message. It is encrypted, so the server cannot see it.
CONTENT_TYPE_TEXT: Final = b"\x01"
CONTENT_TYPE_CONTROL: Final = b"\x02"

# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------

LENGTH_PREFIX_SIZE: Final = 4
UINT32_SIZE: Final = 4
MAX_UINT32: Final = 2**32 - 1

# Largest single field we will ever decode. Anything bigger is rejected
# before any memory is spent on it.
MAX_FIELD_LENGTH: Final = 65536

# Largest plaintext a user may send in one message.
MAX_PLAINTEXT_SIZE: Final = 16384

# ---------------------------------------------------------------------------
# Ratchet
# ---------------------------------------------------------------------------

# Most message keys we will derive and store for messages that have not
# arrived yet. Limits the work a fake "message number" can force on us.
MAX_SKIP: Final = 1000

# ---------------------------------------------------------------------------
# Prekeys and rotation
# ---------------------------------------------------------------------------

ONE_TIME_PREKEY_BATCH: Final = 100
PQ_ONE_TIME_PREKEY_BATCH: Final = 100
PREKEY_REFILL_THRESHOLD: Final = 20

SECONDS_PER_DAY: Final = 24 * 60 * 60
SIGNED_PREKEY_ROTATION_SECONDS: Final = 7 * SECONDS_PER_DAY
SIGNED_PREKEY_GRACE_SECONDS: Final = 7 * SECONDS_PER_DAY

# ---------------------------------------------------------------------------
# Confirmation of Alice and automatic messages
# ---------------------------------------------------------------------------

CONFIRMATION_TIMEOUT_SECONDS: Final = SECONDS_PER_DAY
MAX_UNCONFIRMED_MESSAGES: Final = 50
MAX_UNCONFIRMED_SESSIONS_PER_PEER: Final = 3

# Bob sends an empty reply (carrying CT3) as soon as a new session exists.
AUTO_REPLY_ON_NEW_SESSION: Final = True

# Alice sends an empty confirmation as soon as she has processed CT3.
AUTO_CONFIRM_ON_CT3: Final = True

# After this many received messages without replying, send an empty message
# so the ratchet advances and the session heals. Zero turns it off.
AUTO_HEAL_AFTER_RECEIVED: Final = 0

# ---------------------------------------------------------------------------
# Fingerprints and safety numbers
# ---------------------------------------------------------------------------

SAFETY_NUMBER_BYTES_PER_USER: Final = 30
SAFETY_NUMBER_CHUNK_BYTES: Final = 5
SAFETY_NUMBER_CHUNK_DIGITS: Final = 5
SAFETY_NUMBER_CHUNK_MODULUS: Final = 10**SAFETY_NUMBER_CHUNK_DIGITS

# ---------------------------------------------------------------------------
# Accounts and server
# ---------------------------------------------------------------------------

ACCOUNT_TOKEN_BYTES: Final = 32
MAX_USER_ID_LENGTH: Final = 64
USER_ID_ALLOWED_CHARACTERS: Final = "abcdefghijklmnopqrstuvwxyz0123456789_-"
MAX_PREKEYS_PER_UPLOAD: Final = 200

# Largest encrypted message (or prekey blob) the server accepts.
MAX_WIRE_MESSAGE_SIZE: Final = 131072
DEFAULT_SERVER_URL: Final = "http://127.0.0.1:8000"

# ---------------------------------------------------------------------------
# Demo UI: password-protected device state and display
# ---------------------------------------------------------------------------

# scrypt turns a password into an AES-256 key. N, r and p set how much memory
# and time each guess costs an attacker who copied the state file.
SCRYPT_N: Final = 2**15
SCRYPT_R: Final = 8
SCRYPT_P: Final = 1
SCRYPT_SALT_SIZE: Final = 16
SCRYPT_MAX_MEMORY: Final = 64 * 1024 * 1024
PROTECTED_STATE_FORMAT_VERSION: Final = 1
MIN_PASSWORD_LENGTH: Final = 8

# Derived secrets are shown only as the first characters of their SHA-256
# hash: enough to see that two devices hold the same key, useless to an attacker.
FINGERPRINT_HEX_CHARACTERS: Final = 8
TRANSCRIPT_HEX_CHARACTERS: Final = 16
CIPHERTEXT_PREVIEW_BYTES: Final = 32
DEVICE_POLL_INTERVAL_SECONDS: Final = 1.0
DEMO_CLOCK_SKIP_SECONDS: Final = SECONDS_PER_DAY
