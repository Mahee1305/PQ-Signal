"""Every exception the PQ-Signal protocol raises.

The protocol never signals failure by returning None or False, because a
caller can forget to check a return value. It raises one of these instead.
They all inherit from PQSignalError, so a caller can catch "any protocol
error" in one place.
"""


class PQSignalError(Exception):
    """Base class for every protocol error."""


class EncodingError(PQSignalError):
    """Bytes could not be parsed: wrong length, wrong field count, or garbage."""


class InvalidKeyError(PQSignalError):
    """A key is malformed, or a key exchange produced a forbidden value."""


class SignatureError(PQSignalError):
    """A signature (or one half of a hybrid signature) did not verify."""


class DowngradeError(PQSignalError):
    """Something tried to make us use less post-quantum protection than required."""


class UnsupportedVersionError(PQSignalError):
    """A message carries a protocol version we do not speak."""


class UnknownPrekeyError(PQSignalError):
    """A message refers to a prekey we do not have, or have already used."""


class ReplayError(PQSignalError):
    """An initial message was seen before and must not start a second session."""


class DecryptionError(PQSignalError):
    """Authenticated decryption failed: wrong key, or the data was changed."""


class SkippedMessageLimitError(DecryptionError):
    """A message asks us to skip more message keys than we allow."""


class ConfirmationError(PQSignalError):
    """Alice's confirmation tag is missing or wrong on a chain that requires it."""


class SessionError(PQSignalError):
    """A session is missing, closed, or a session limit was reached."""


class NetworkError(PQSignalError):
    """The client could not complete a request to the server."""


class IdentityChangedError(PQSignalError):
    """A contact's identity keys differ from the ones seen before (compare safety numbers)."""
