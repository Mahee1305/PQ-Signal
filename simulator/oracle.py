"""The "Shor" oracle: the power a large quantum computer would give an attacker.

Shor's algorithm computes discrete logarithms, so a quantum attacker can
recover the private key of ANY X25519 or Ed25519 public key it sees. We
cannot run Shor, so we model it with an oracle: during a simulation, every
classical key pair is recorded the moment it is created, and the oracle can
then return the private key for any public key.

The oracle has no power over ML-KEM or ML-DSA keys, exactly like Shor.

How recording works: inside `recording_classical_keys()`, the two classical
key-generation functions of our primitives are temporarily replaced by
versions that also record what they return. The real protocol code contains
no hooks for this and never imports the simulator (a test checks this);
the replacement exists only for the duration of the `with` block.

Because the replacement is process-wide, only one recording may run at a
time: a lock makes concurrent simulations (for example two web requests)
wait for each other instead of undoing each other's replacement.
"""

import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from pqsignal.errors import InvalidKeyError
from pqsignal.primitives import dh, sig

_RECORDING_LOCK = threading.RLock()


class QuantumOracle:
    """Returns the private key of any classical public key created while recording."""

    def __init__(self) -> None:
        self._x25519_private_keys: dict[bytes, bytes] = {}
        self._ed25519_private_keys: dict[bytes, bytes] = {}

    def record_x25519(self, keypair: dh.X25519KeyPair) -> None:
        """Remember an X25519 key pair (what Shor would let us recompute later)."""
        self._x25519_private_keys[keypair.public_key] = keypair.private_key

    def record_ed25519(self, keypair: sig.Ed25519KeyPair) -> None:
        """Remember an Ed25519 key pair."""
        self._ed25519_private_keys[keypair.public_key] = keypair.private_key

    def recover_x25519_keypair(self, public_key: bytes) -> dh.X25519KeyPair:
        """Shor on X25519: public key in, full key pair out."""
        private_key = self._x25519_private_keys.get(public_key)
        if private_key is None:
            raise InvalidKeyError("the oracle never saw this X25519 public key")
        return dh.X25519KeyPair(private_key=private_key, public_key=public_key)

    def recover_ed25519_keypair(self, public_key: bytes) -> sig.Ed25519KeyPair:
        """Shor on Ed25519: public key in, full key pair out (so signatures can be forged)."""
        private_key = self._ed25519_private_keys.get(public_key)
        if private_key is None:
            raise InvalidKeyError("the oracle never saw this Ed25519 public key")
        return sig.Ed25519KeyPair(private_key=private_key, public_key=public_key)


@contextmanager
def recording_classical_keys() -> Iterator[QuantumOracle]:
    """Record every classical key pair created inside the `with` block.

    The original functions are always restored afterwards, even if the
    block raises.
    """
    with _RECORDING_LOCK:
        yield from _record_while_locked()


def _record_while_locked() -> Iterator[QuantumOracle]:
    """Swap in the recording functions, yield the oracle, then restore the originals."""
    oracle = QuantumOracle()
    original_x25519: Callable[[], dh.X25519KeyPair] = dh.generate_x25519_keypair
    original_ed25519: Callable[[], sig.Ed25519KeyPair] = sig.generate_ed25519_keypair

    def recording_x25519() -> dh.X25519KeyPair:
        keypair = original_x25519()
        oracle.record_x25519(keypair)
        return keypair

    def recording_ed25519() -> sig.Ed25519KeyPair:
        keypair = original_ed25519()
        oracle.record_ed25519(keypair)
        return keypair

    dh.generate_x25519_keypair = recording_x25519
    sig.generate_ed25519_keypair = recording_ed25519
    try:
        yield oracle
    finally:
        dh.generate_x25519_keypair = original_x25519
        sig.generate_ed25519_keypair = original_ed25519
