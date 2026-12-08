"""A device's saved state, encrypted under the user's password.

The state file holds private keys, so it must be useless to anyone who
copies it. The password is stretched into an AES-256 key with scrypt, a
deliberately slow and memory-hungry function, so every password guess an
attacker makes costs real time and memory. The state is then encrypted with
AES-256-GCM. A wrong password makes the authentication tag check fail, so
it is detected without ever comparing passwords.

The username is part of the associated data, so one user's file cannot be
swapped in for another's. The key is derived once at login and kept only in
memory; every save uses a fresh random nonce.
"""

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from client.storage import dataclass_from_json, to_json_value
from pqsignal.constants import (
    AES_256_KEY_SIZE,
    AES_GCM_NONCE_SIZE,
    LABEL_PROTECTED_STATE,
    PROTECTED_STATE_FORMAT_VERSION,
    SCRYPT_MAX_MEMORY,
    SCRYPT_N,
    SCRYPT_P,
    SCRYPT_R,
    SCRYPT_SALT_SIZE,
)
from pqsignal.encoding import encode_fields
from pqsignal.errors import DecryptionError
from pqsignal.primitives import aead

OWNER_READ_WRITE_ONLY = 0o600
T = TypeVar("T")


class WrongPasswordError(Exception):
    """The password did not decrypt the state file (or the file was changed)."""


class StateFileMissingError(Exception):
    """There is no saved state for this username on this device."""


@dataclass(frozen=True)
class StateKey:
    """The AES key derived from a password, together with the salt that produced it."""

    salt: bytes
    key: bytes


def derive_state_key(password: str, salt: bytes) -> StateKey:
    """Stretch a password into a 32-byte key with scrypt (memory-hard, slow on purpose)."""
    key = hashlib.scrypt(
        password.encode(),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAX_MEMORY,
        dklen=AES_256_KEY_SIZE,
    )
    return StateKey(salt=salt, key=key)


def new_state_key(password: str) -> StateKey:
    """Derive a key for a brand-new state file, with a fresh random salt."""
    return derive_state_key(password, os.urandom(SCRYPT_SALT_SIZE))


def _associated_data(username: str) -> bytes:
    """Bind the ciphertext to the label, the format version and the username."""
    return encode_fields(
        [LABEL_PROTECTED_STATE, bytes([PROTECTED_STATE_FORMAT_VERSION]), username.encode()]
    )


def state_path(state_directory: Path, username: str) -> Path:
    """Where a user's encrypted state lives on this device."""
    return state_directory / f"{username}.state"


def save_protected_state(value: Any, path: Path, username: str, state_key: StateKey) -> None:
    """Encrypt `value` and write it atomically, readable by its owner only."""
    plaintext = json.dumps(to_json_value(value)).encode()
    nonce = os.urandom(AES_GCM_NONCE_SIZE)
    ciphertext = aead.aes_256_gcm_encrypt(
        state_key.key, nonce, plaintext, _associated_data(username)
    )
    document = {
        "format_version": PROTECTED_STATE_FORMAT_VERSION,
        "username": username,
        "kdf": {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P},
        "salt": base64.b64encode(state_key.salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, OWNER_READ_WRITE_ONLY)
    with os.fdopen(descriptor, "w") as state_file:
        json.dump(document, state_file)
    temporary.replace(path)


def load_protected_state(
    path: Path, username: str, password: str, cls: type[T]
) -> tuple[T, StateKey]:
    """Decrypt a user's state. Returns the state and the key for later saves.

    Raises StateFileMissingError or WrongPasswordError.
    """
    if not path.exists():
        raise StateFileMissingError(f"no account named {username!r} on this device")
    document = json.loads(path.read_text())
    if (
        document.get("format_version") != PROTECTED_STATE_FORMAT_VERSION
        or document.get("username") != username
    ):
        raise WrongPasswordError("this state file belongs to another user or format")
    state_key = derive_state_key(password, base64.b64decode(document["salt"]))
    try:
        plaintext = aead.aes_256_gcm_decrypt(
            state_key.key,
            base64.b64decode(document["nonce"]),
            base64.b64decode(document["ciphertext"]),
            _associated_data(username),
        )
    except DecryptionError as error:
        raise WrongPasswordError("wrong password") from error
    return dataclass_from_json(json.loads(plaintext), cls), state_key
