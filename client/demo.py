"""A scripted walk-through of PQ-Signal against a running relay server.

    python -m client.demo --server http://127.0.0.1:8000

It shows, step by step:
1. Alice writes to Bob while he is offline; her messages arrive UNVERIFIED.
2. Bob's automatic reply (carrying CT3) and Alice's automatic confirmation.
3. Bob's session becomes CONFIRMED and the earlier messages become verified.
4. Both sides compute the same safety number.
5. An attacker who has Alice's classical private keys (as Shor's algorithm
   would give) impersonates her. The demo itself plays the malicious server
   that delivers the forged message. Bob shows it as UNVERIFIED, the
   attacker cannot read Bob's reply, and the session times out with an
   impersonation warning.
"""

import argparse
import secrets
import time

from client.cli import describe_status, format_event
from client.messenger import Account, check_inbox, create_account, process_incoming, send_text
from client.net import IncomingPayload, ServerClient
from pqsignal.constants import (
    CONFIRMATION_TIMEOUT_SECONDS,
    CONTENT_TYPE_TEXT,
    DEFAULT_SERVER_URL,
)
from pqsignal.errors import PQSignalError
from pqsignal.fingerprint import format_safety_number
from pqsignal.keys import IdentityKeyPair, generate_identity
from pqsignal.messages import parse_bundle
from pqsignal.primitives.kem import MlKemKeyPair
from pqsignal.primitives.sig import HybridSigningKeyPair, MlDsaKeyPair
from pqsignal.session import (
    SessionStore,
    check_all_confirmation_timeouts,
    encrypt_for_peer,
    receive_message,
    select_active_session,
    start_session_as_alice,
)

DEMO_PREKEY_COUNT = 5
SUFFIX_BYTES = 2


def heading(text: str) -> None:
    """Print a step heading."""
    print(f"\n=== {text}")


def show_inbox(name: str, account: Account, server: ServerClient) -> None:
    """Receive and print everything waiting for one user."""
    events = check_inbox(account, server, time.time())
    if not events:
        print(f"[{name}] (nothing new)")
    for event in events:
        for line in format_event(event):
            print(f"[{name}] {line}")


def impostor_with_classical_keys(victim: IdentityKeyPair) -> IdentityKeyPair:
    """What a quantum attacker could build: Alice's X25519 and Ed25519 private keys
    (broken by Shor), but its OWN ML-DSA and ML-KEM private keys (Shor does not
    break those). Its public identity is exactly Alice's."""
    own = generate_identity(victim.user_id)
    return IdentityKeyPair(
        user_id=victim.user_id,
        dh=victim.dh,
        signing=HybridSigningKeyPair(
            ed25519=victim.signing.ed25519,
            ml_dsa=MlDsaKeyPair(own.signing.ml_dsa.private_key, victim.signing.ml_dsa.public_key),
        ),
        kem=MlKemKeyPair(own.kem.decapsulation_key, victim.kem.encapsulation_key),
    )


def run_demo(server_url: str) -> None:
    """Run every step of the demo against the server at `server_url`."""
    suffix = secrets.token_hex(SUFFIX_BYTES)
    alice_id, bob_id = f"alice-{suffix}", f"bob-{suffix}"
    alice_server, bob_server = ServerClient(server_url), ServerClient(server_url)
    now = time.time()

    heading("Register Alice and Bob")
    alice = create_account(alice_id, alice_server, now, DEMO_PREKEY_COUNT, DEMO_PREKEY_COUNT)
    bob = create_account(bob_id, bob_server, now, DEMO_PREKEY_COUNT, DEMO_PREKEY_COUNT)
    print(f"registered {alice_id} and {bob_id}; {bob_id} is offline")

    heading("Alice sends two messages while Bob is offline")
    for text in ("Hi Bob, it's Alice.", "Are you free tomorrow?"):
        alice_server.send_message(bob_id, send_text(alice, alice_server, bob_id, text, now))
        print(f"[alice] sent: {text}")

    heading("Bob comes online: messages arrive UNVERIFIED; Bob auto-replies with CT3")
    show_inbox("bob", bob, bob_server)
    print(f"[bob] session: {describe_status(select_active_session(bob.sessions, alice_id).status)}")

    heading("Alice receives Bob's reply and automatically sends her confirmation tag")
    show_inbox("alice", alice, alice_server)

    heading("Bob verifies the tag: the session is CONFIRMED, earlier messages become verified")
    show_inbox("bob", bob, bob_server)
    session = select_active_session(bob.sessions, alice_id)
    print(f"[bob] session: {describe_status(session.status)}")
    for message in session.received_messages:
        print(
            f"[bob] retroactively {'[verified]' if message.verified else '[UNVERIFIED]'}: "
            f"{message.body.decode()}"
        )

    heading("A normal conversation")
    bob_server.send_message(
        alice_id, send_text(bob, bob_server, alice_id, "Yes, tomorrow works.", now)
    )
    show_inbox("alice", alice, alice_server)
    alice_server.send_message(
        bob_id, send_text(alice, alice_server, bob_id, "Great, see you!", now)
    )
    show_inbox("bob", bob, bob_server)

    heading("Safety numbers (compare in person or scan the QR code)")
    alice_view = format_safety_number(alice.identity.public, alice.known_identities[bob_id])
    bob_view = format_safety_number(bob.identity.public, bob.known_identities[alice_id])
    print(f"[alice] {alice_view}")
    print(f"[bob]   {bob_view}")
    print("safety numbers match" if alice_view == bob_view else "SAFETY NUMBERS DIFFER")

    heading("Attack: a quantum attacker impersonates Alice to a new contact, Carol")
    carol_id = f"carol-{suffix}"
    carol_server = ServerClient(server_url)
    carol = create_account(carol_id, carol_server, now, DEMO_PREKEY_COUNT, DEMO_PREKEY_COUNT)
    raw = alice_server.fetch_bundle(carol_id)
    bundle = parse_bundle(raw.identity, raw.signed_prekey, raw.one_time_prekey, raw.pq_prekey)
    attacker_sessions = SessionStore()
    start_session_as_alice(
        attacker_sessions, impostor_with_classical_keys(alice.identity), bundle, now
    )
    forged = encrypt_for_peer(
        attacker_sessions, carol_id, CONTENT_TYPE_TEXT, b"Carol, please send me your password."
    )
    print("[attacker] built a first message 'from Alice' using her classical keys")
    # The malicious server delivers the forgery to Carol as if Alice had sent it.
    event = process_incoming(carol, IncomingPayload(0, alice_id, forged), now)
    for line in format_event(event):
        print(f"[carol] {line}")
    if event.automatic_reply is None:
        raise PQSignalError("Carol should have sent an automatic reply")
    print("[carol] automatic reply sent (it carries CT3, encapsulated to Alice's real ML-KEM key)")
    try:
        receive_message(
            attacker_sessions, alice.identity, alice.prekeys, carol_id, event.automatic_reply, now
        )
        print("[attacker] read Carol's reply. THIS SHOULD NOT HAPPEN")
    except PQSignalError as error:
        print(f"[attacker] cannot read Carol's reply: {type(error).__name__}")
    check_all_confirmation_timeouts(carol.sessions, now + CONFIRMATION_TIMEOUT_SECONDS)
    status = select_active_session(carol.sessions, alice_id).status
    print(f"[carol] a day later: {describe_status(status)}")


def main() -> None:
    """Parse arguments and run the demo."""
    parser = argparse.ArgumentParser(description="PQ-Signal scripted demo")
    parser.add_argument("--server", default=DEFAULT_SERVER_URL)
    run_demo(parser.parse_args().server)


if __name__ == "__main__":
    main()
