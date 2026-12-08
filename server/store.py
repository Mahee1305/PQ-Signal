"""SQLite storage for the relay server.

The server is untrusted, and is designed to need nothing secret: it stores
users' public keys and the encrypted messages waiting for delivery. Prekeys
are stored as opaque byte strings ("blobs"). The server never parses them,
it only hands them out.

Every method takes the store's lock, and changes that must happen together
run inside one SQLite transaction.
"""

import hmac
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass

from pqsignal.constants import ACCOUNT_TOKEN_BYTES
from pqsignal.primitives.kdf import sha256

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id               TEXT PRIMARY KEY,
    token_hash            BLOB NOT NULL,
    identity              BLOB NOT NULL,
    signed_prekey         BLOB NOT NULL,
    pq_last_resort_prekey BLOB
);
CREATE TABLE IF NOT EXISTS one_time_prekeys (
    user_id TEXT    NOT NULL,
    key_id  INTEGER NOT NULL,
    prekey  BLOB    NOT NULL,
    PRIMARY KEY (user_id, key_id)
);
CREATE TABLE IF NOT EXISTS pq_one_time_prekeys (
    user_id TEXT    NOT NULL,
    key_id  INTEGER NOT NULL,
    prekey  BLOB    NOT NULL,
    PRIMARY KEY (user_id, key_id)
);
CREATE TABLE IF NOT EXISTS messages (
    message_id INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient  TEXT    NOT NULL,
    sender     TEXT    NOT NULL,
    payload    BLOB    NOT NULL,
    created_at REAL    NOT NULL
);
"""


class StoreError(Exception):
    """A request the store cannot satisfy (unknown user, duplicate user, bad token)."""


@dataclass(frozen=True)
class StoredBundle:
    """What the server hands out for one user: public keys only, as stored blobs."""

    identity: bytes
    signed_prekey: bytes
    one_time_prekey: bytes | None
    pq_prekey: bytes | None


@dataclass(frozen=True)
class QueuedMessage:
    """An encrypted message waiting for its recipient."""

    message_id: int
    sender: str
    payload: bytes


@dataclass(frozen=True)
class PrekeyCounts:
    """How many one-time prekeys of each kind the server still holds for a user."""

    one_time: int
    pq_one_time: int


class ServerStore:
    """All of the server's state, kept in one SQLite database."""

    def __init__(self, database_path: str) -> None:
        # One connection shared by all requests, protected by a lock.
        # isolation_level=None lets us start transactions ourselves.
        self._connection = sqlite3.connect(
            database_path, check_same_thread=False, isolation_level=None
        )
        self._lock = threading.Lock()
        with self._lock:
            self._connection.executescript(SCHEMA)

    # -- accounts --------------------------------------------------------------

    def register_user(
        self,
        user_id: str,
        identity: bytes,
        signed_prekey: bytes,
        pq_last_resort_prekey: bytes | None,
        one_time_prekeys: list[tuple[int, bytes]],
        pq_one_time_prekeys: list[tuple[int, bytes]],
    ) -> str:
        """Create an account and return its secret access token.

        Only a hash of the token is stored, so a copy of the database does
        not let anyone act as the user.
        """
        token = secrets.token_urlsafe(ACCOUNT_TOKEN_BYTES)
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                existing = self._connection.execute(
                    "SELECT 1 FROM users WHERE user_id = ?", (user_id,)
                ).fetchone()
                if existing is not None:
                    raise StoreError(f"user {user_id!r} already exists")
                self._connection.execute(
                    "INSERT INTO users VALUES (?, ?, ?, ?, ?)",
                    (
                        user_id,
                        sha256(token.encode()),
                        identity,
                        signed_prekey,
                        pq_last_resort_prekey,
                    ),
                )
                self._insert_prekeys("one_time_prekeys", user_id, one_time_prekeys)
                self._insert_prekeys("pq_one_time_prekeys", user_id, pq_one_time_prekeys)
                self._connection.execute("COMMIT")
            except BaseException:
                self._connection.execute("ROLLBACK")
                raise
        return token

    def authenticate(self, token: str) -> str:
        """Return the user ID that owns `token`, or raise StoreError."""
        token_hash = sha256(token.encode())
        with self._lock:
            row = self._connection.execute(
                "SELECT user_id, token_hash FROM users WHERE token_hash = ?", (token_hash,)
            ).fetchone()
        # Compare in constant time as a second check, so timing reveals nothing.
        if row is None or not hmac.compare_digest(row[1], token_hash):
            raise StoreError("invalid token")
        return str(row[0])

    def user_exists(self, user_id: str) -> bool:
        """Report whether an account with this ID exists."""
        with self._lock:
            row = self._connection.execute(
                "SELECT 1 FROM users WHERE user_id = ?", (user_id,)
            ).fetchone()
        return row is not None

    # -- prekeys ---------------------------------------------------------------

    def add_one_time_prekeys(
        self,
        user_id: str,
        one_time_prekeys: list[tuple[int, bytes]],
        pq_one_time_prekeys: list[tuple[int, bytes]],
    ) -> None:
        """Add more one-time prekeys (both kinds) for an existing user."""
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._insert_prekeys("one_time_prekeys", user_id, one_time_prekeys)
                self._insert_prekeys("pq_one_time_prekeys", user_id, pq_one_time_prekeys)
                self._connection.execute("COMMIT")
            except BaseException:
                self._connection.execute("ROLLBACK")
                raise

    def replace_signed_prekeys(
        self, user_id: str, signed_prekey: bytes, pq_last_resort_prekey: bytes | None
    ) -> None:
        """Replace a user's signed prekey and last-resort PQ prekey after rotation."""
        with self._lock:
            self._connection.execute(
                "UPDATE users SET signed_prekey = ?, pq_last_resort_prekey = ? WHERE user_id = ?",
                (signed_prekey, pq_last_resort_prekey, user_id),
            )

    def count_prekeys(self, user_id: str) -> PrekeyCounts:
        """Count the one-time prekeys the server still holds for a user."""
        with self._lock:
            one_time = self._connection.execute(
                "SELECT COUNT(*) FROM one_time_prekeys WHERE user_id = ?", (user_id,)
            ).fetchone()[0]
            pq_one_time = self._connection.execute(
                "SELECT COUNT(*) FROM pq_one_time_prekeys WHERE user_id = ?", (user_id,)
            ).fetchone()[0]
        return PrekeyCounts(one_time=int(one_time), pq_one_time=int(pq_one_time))

    def pop_bundle(self, user_id: str) -> StoredBundle:
        """Return a user's bundle, removing the one-time prekeys it hands out.

        Reading and deleting happen inside one BEGIN IMMEDIATE transaction,
        which takes the write lock first. Two people fetching the same
        user's bundle at the same moment can therefore never receive the
        same one-time prekey.
        """
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                user = self._connection.execute(
                    "SELECT identity, signed_prekey, pq_last_resort_prekey "
                    "FROM users WHERE user_id = ?",
                    (user_id,),
                ).fetchone()
                if user is None:
                    raise StoreError(f"unknown user {user_id!r}")
                one_time_prekey = self._take_lowest_prekey("one_time_prekeys", user_id)
                pq_one_time_prekey = self._take_lowest_prekey("pq_one_time_prekeys", user_id)
                self._connection.execute("COMMIT")
            except BaseException:
                self._connection.execute("ROLLBACK")
                raise

        identity, signed_prekey, pq_last_resort_prekey = user
        # Prefer a one-time PQ prekey; fall back to the last-resort one.
        pq_prekey = pq_one_time_prekey if pq_one_time_prekey is not None else pq_last_resort_prekey
        return StoredBundle(
            identity=identity,
            signed_prekey=signed_prekey,
            one_time_prekey=one_time_prekey,
            pq_prekey=pq_prekey,
        )

    # -- message queue ---------------------------------------------------------

    def queue_message(self, sender: str, recipient: str, payload: bytes) -> None:
        """Store an encrypted message until the recipient collects it."""
        with self._lock:
            self._connection.execute(
                "INSERT INTO messages (recipient, sender, payload, created_at) VALUES (?, ?, ?, ?)",
                (recipient, sender, payload, time.time()),
            )

    def pending_messages(self, recipient: str) -> list[QueuedMessage]:
        """List a recipient's waiting messages, oldest first, without deleting them."""
        with self._lock:
            rows = self._connection.execute(
                "SELECT message_id, sender, payload FROM messages "
                "WHERE recipient = ? ORDER BY message_id",
                (recipient,),
            ).fetchall()
        return [QueuedMessage(message_id=row[0], sender=row[1], payload=row[2]) for row in rows]

    def delete_messages(self, recipient: str, message_ids: list[int]) -> None:
        """Delete delivered messages. Only the recipient's own messages can be deleted."""
        with self._lock:
            self._connection.executemany(
                "DELETE FROM messages WHERE recipient = ? AND message_id = ?",
                [(recipient, message_id) for message_id in message_ids],
            )

    # -- helpers ---------------------------------------------------------------

    def _insert_prekeys(self, table: str, user_id: str, prekeys: list[tuple[int, bytes]]) -> None:
        """Insert (key_id, blob) pairs into one of the two prekey tables.

        `table` is always one of our own constant table names, never user input.
        """
        try:
            self._connection.executemany(
                f"INSERT INTO {table} (user_id, key_id, prekey) VALUES (?, ?, ?)",  # noqa: S608
                [(user_id, key_id, blob) for key_id, blob in prekeys],
            )
        except sqlite3.IntegrityError as error:
            raise StoreError("a prekey with this ID was already uploaded") from error

    def _take_lowest_prekey(self, table: str, user_id: str) -> bytes | None:
        """Remove and return the prekey with the lowest ID, or None if there are none left.

        Must be called inside a transaction.
        """
        row = self._connection.execute(
            f"SELECT key_id, prekey FROM {table} WHERE user_id = ? "  # noqa: S608
            "ORDER BY key_id LIMIT 1",
            (user_id,),
        ).fetchone()
        if row is None:
            return None
        self._connection.execute(
            f"DELETE FROM {table} WHERE user_id = ? AND key_id = ?",  # noqa: S608
            (user_id, row[0]),
        )
        return bytes(row[1])
