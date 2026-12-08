"""The passive follower: an eavesdropper that recomputes the ratchet from headers.

The follower never talks to anyone. It watches messages in the order they are
sent and rebuilds every key the two parties use:

* the X25519 part of each new ratchet step comes from the Shor oracle, which
  turns the sender's new public ratchet key into its private key;
* anything else must come from stolen state (or a recovered session key).

For the classical protocol that is enough forever: every ratchet secret is a
Diffie-Hellman value. For PQ-Signal each new chain also needs an ML-KEM
secret, decapsulated with the receiver's current ML-KEM ratchet key. Once a
chain is encapsulated to a key the follower never stole, the follower is
locked out of every later chain, which is post-compromise security at work.
"""

from collections.abc import Callable
from dataclasses import dataclass, field

from pqsignal.encoding import decode_fields, encode_fields
from pqsignal.messages import InitialMessage, MessageHeader, parse_wire_message
from pqsignal.primitives import aead, dh, kem
from pqsignal.ratchet import (
    RatchetState,
    build_associated_data,
    chain_step,
    derive_message_key_and_nonce,
    root_step,
)
from simulator import classical_variant as cv
from simulator.oracle import QuantumOracle


class FollowerLockedOutError(Exception):
    """The follower lacks a secret it needs (an ML-KEM key it never stole)."""


@dataclass
class FollowedChain:
    """One sending chain the follower can derive keys for."""

    chain_key: bytes
    next_number: int
    stored_keys: dict[int, bytes] = field(default_factory=dict)


ChainStep = Callable[[bytes], tuple[bytes, bytes]]


def take_message_key(chain: FollowedChain, number: int, step: ChainStep) -> bytes:
    """Derive (or recall) the message key for message `number` of a chain.

    `step` is the protocol's chain-step function, so the same bookkeeping
    serves both the PQ protocol and the classical variant.
    """
    stored = chain.stored_keys.pop(number, None)
    if stored is not None:
        return stored
    if number < chain.next_number:
        raise FollowerLockedOutError("that message key was already used")
    while chain.next_number < number:
        chain.chain_key, skipped = step(chain.chain_key)
        chain.stored_keys[chain.next_number] = skipped
        chain.next_number += 1
    chain.chain_key, message_key = step(chain.chain_key)
    chain.next_number += 1
    return message_key


# ---------------------------------------------------------------------------
# Following PQ-Signal
# ---------------------------------------------------------------------------


@dataclass
class PqFollower:
    """Follows a PQ-Signal conversation from a stolen state.

    `ratchet_public_keys` and `kem_public_keys` hold each party's current
    ratchet keys; `known_kem_private_keys` maps an ML-KEM encapsulation key
    to its decapsulation key, for the keys the follower stole.
    """

    oracle: QuantumOracle
    transcript_hash: bytes
    root_key: bytes
    ratchet_public_keys: dict[str, bytes]
    kem_public_keys: dict[str, bytes | None]
    known_kem_private_keys: dict[bytes, bytes]
    chains: dict[bytes, FollowedChain]
    locked_out: bool = False

    @classmethod
    def from_stolen_state(
        cls, oracle: QuantumOracle, state: RatchetState, owner: str, peer: str
    ) -> "PqFollower":
        """Start following with a complete copy of `owner`'s ratchet state."""
        if state.peer_ratchet_public_key is None:
            raise FollowerLockedOutError("the stolen state has no peer yet")
        chains: dict[bytes, FollowedChain] = {}
        if state.sending_chain_key is not None:
            chains[state.own_ratchet.dh.public_key] = FollowedChain(
                state.sending_chain_key, state.sending_message_number
            )
        if state.receiving_chain_key is not None:
            chains[state.peer_ratchet_public_key] = FollowedChain(
                state.receiving_chain_key,
                state.receiving_message_number,
                {
                    number: key
                    for (public_key, number), (key, _) in state.skipped_message_keys.items()
                    if public_key == state.peer_ratchet_public_key
                },
            )
        own_kem = state.own_ratchet.kem
        return cls(
            oracle=oracle,
            transcript_hash=state.transcript_hash,
            root_key=state.root_key,
            ratchet_public_keys={
                owner: state.own_ratchet.dh.public_key,
                peer: state.peer_ratchet_public_key,
            },
            kem_public_keys={
                owner: own_kem.encapsulation_key if own_kem is not None else None,
                peer: state.peer_kem_encapsulation_key,
            },
            known_kem_private_keys=(
                {own_kem.encapsulation_key: own_kem.decapsulation_key}
                if own_kem is not None
                else {}
            ),
            chains=chains,
        )

    def _follow_new_chain(self, sender: str, receiver: str, header: MessageHeader) -> None:
        """Recompute the root step that created the sender's new chain."""
        if self.locked_out:
            raise FollowerLockedOutError("already locked out of the root key")
        # Shor gives the sender's new ratchet private key from its public key.
        sender_key = self.oracle.recover_x25519_keypair(header.ratchet_public_key)
        dh_output = dh.x25519_shared_secret(
            sender_key.private_key, self.ratchet_public_keys[receiver]
        )
        # The ML-KEM secret needs the receiver's current decapsulation key.
        receiver_kem_key = self.kem_public_keys[receiver]
        decapsulation_key = (
            self.known_kem_private_keys.get(receiver_kem_key) if receiver_kem_key else None
        )
        if (
            decapsulation_key is None
            or header.kem_ciphertext is None
            or header.identity_ciphertext is not None
        ):
            self.locked_out = True
            raise FollowerLockedOutError(
                "this chain needs an ML-KEM secret for a key generated after the theft"
            )
        kem_secret = kem.ml_kem_decapsulate(
            kem.ML_KEM_768, decapsulation_key, header.kem_ciphertext
        )
        self.root_key, chain_key = root_step(
            self.root_key, dh_output, kem_secret, self.transcript_hash, header.kem_ciphertext
        )
        self.chains[header.ratchet_public_key] = FollowedChain(chain_key, 0)
        self.ratchet_public_keys[sender] = header.ratchet_public_key
        self.kem_public_keys[sender] = header.kem_encapsulation_key

    def observe(self, sender: str, receiver: str, data: bytes) -> bytes:
        """Try to read one message. Returns the plaintext or raises FollowerLockedOutError."""
        wire_message = parse_wire_message(data)
        message = wire_message.message if isinstance(wire_message, InitialMessage) else wire_message
        header = message.header
        if header.ratchet_public_key not in self.chains:
            self._follow_new_chain(sender, receiver, header)
        key, nonce = derive_message_key_and_nonce(
            take_message_key(
                self.chains[header.ratchet_public_key], header.message_number, chain_step
            )
        )
        return aead.aes_256_gcm_decrypt(
            key, nonce, message.ciphertext, build_associated_data(self.transcript_hash, header)
        )


# ---------------------------------------------------------------------------
# Following the classical (PQ-off) protocol
# ---------------------------------------------------------------------------


@dataclass
class ClassicalFollower:
    """Follows a classical conversation. With the oracle it never gets locked out."""

    oracle: QuantumOracle
    transcript_hash: bytes
    root_key: bytes
    ratchet_public_keys: dict[str, bytes]
    chains: dict[bytes, FollowedChain]

    @classmethod
    def from_session_key(
        cls,
        oracle: QuantumOracle,
        transcript_hash: bytes,
        session_key: bytes,
        bob_signed_prekey: bytes,
    ) -> "ClassicalFollower":
        """Start from a recovered session key: Bob's first ratchet key is his signed prekey."""
        return cls(oracle, transcript_hash, session_key, {"bob": bob_signed_prekey}, {})

    @classmethod
    def from_stolen_state(
        cls, oracle: QuantumOracle, state: cv.ClassicalRatchetState, owner: str, peer: str
    ) -> "ClassicalFollower":
        """Start following with a complete copy of `owner`'s classical ratchet state."""
        if state.peer_ratchet_public_key is None:
            raise FollowerLockedOutError("the stolen state has no peer yet")
        chains: dict[bytes, FollowedChain] = {}
        if state.sending_chain_key is not None:
            chains[state.own_ratchet.public_key] = FollowedChain(
                state.sending_chain_key, state.sending_message_number
            )
        if state.receiving_chain_key is not None:
            chains[state.peer_ratchet_public_key] = FollowedChain(
                state.receiving_chain_key, state.receiving_message_number
            )
        return cls(
            oracle,
            state.transcript_hash,
            state.root_key,
            {owner: state.own_ratchet.public_key, peer: state.peer_ratchet_public_key},
            chains,
        )

    def observe(self, sender: str, receiver: str, ratchet_message: bytes) -> bytes:
        """Read one classical ratchet message (header and ciphertext)."""
        header_bytes, ciphertext = decode_fields(ratchet_message, 2)
        header = cv.parse_classical_header(header_bytes)
        if header.ratchet_public_key not in self.chains:
            sender_key = self.oracle.recover_x25519_keypair(header.ratchet_public_key)
            dh_output = dh.x25519_shared_secret(
                sender_key.private_key, self.ratchet_public_keys[receiver]
            )
            self.root_key, chain_key = cv.classical_root_step(
                self.root_key, dh_output, self.transcript_hash
            )
            self.chains[header.ratchet_public_key] = FollowedChain(chain_key, 0)
            self.ratchet_public_keys[sender] = header.ratchet_public_key
        key, nonce = cv.classical_message_key_and_nonce(
            take_message_key(
                self.chains[header.ratchet_public_key],
                header.message_number,
                cv.classical_chain_step,
            )
        )
        return aead.aes_256_gcm_decrypt(
            key, nonce, ciphertext, encode_fields([self.transcript_hash, header_bytes])
        )
