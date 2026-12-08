"""The PQ-Signal command-line client.

Usage:
    python -m client.cli --user alice register
    python -m client.cli --user alice send bob "hello"
    python -m client.cli --user bob inbox
    python -m client.cli --user alice chat bob
    python -m client.cli --user alice safety bob
    python -m client.cli --user alice status

Each user's keys and sessions live in <state-dir>/<user>.json.
"""

import argparse
import asyncio
import sys
import time
from pathlib import Path

from client.messenger import (
    Account,
    IncomingEvent,
    check_inbox,
    create_account,
    maintain,
    process_incoming,
    send_text,
)
from client.net import ServerClient
from client.storage import StateFileError, load_state, save_state
from pqsignal.constants import DEFAULT_SERVER_URL
from pqsignal.errors import PQSignalError
from pqsignal.fingerprint import build_safety_qr_payload, format_safety_number
from pqsignal.session import SessionStatus

DEFAULT_STATE_DIRECTORY = "client_state"
EXIT_FAILURE = 1

# ---------------------------------------------------------------------------
# Showing things to the user
# ---------------------------------------------------------------------------


def describe_badge(verified: bool) -> str:
    """The badge shown in front of every received message."""
    return "[verified]" if verified else "[UNVERIFIED]"


def describe_status(status: SessionStatus | None) -> str:
    """A one-line explanation of a session's authentication status."""
    if status is SessionStatus.CONFIRMED:
        return "confirmed: post-quantum authenticated in both directions"
    if status is SessionStatus.UNCONFIRMED:
        return "unconfirmed: waiting for the sender's post-quantum confirmation"
    if status is SessionStatus.TIMED_OUT:
        return "WARNING: confirmation never arrived. This may be an impersonation attempt"
    if status is SessionStatus.FAILED:
        return "WARNING: the confirmation was invalid. The session was closed"
    return "no session"


def format_event(event: IncomingEvent) -> list[str]:
    """Turn one processed message into the lines printed for the user."""
    lines = []
    if event.error is not None:
        lines.append(f"rejected a message from {event.peer_id} ({event.error})")
        if event.session_status in (SessionStatus.TIMED_OUT, SessionStatus.FAILED):
            lines.append(f"  {describe_status(event.session_status)}")
        return lines
    if event.identity_changed:
        lines.append(f"WARNING: {event.peer_id}'s identity keys changed. Compare safety numbers.")
    if event.new_session:
        lines.append(f"new session from {event.peer_id}")
    if event.message is not None:
        lines.append(
            f"{describe_badge(event.message.verified)} {event.peer_id}: "
            f"{event.message.body.decode(errors='replace')}"
        )
    else:
        # An automatic control message: show what it did to the session.
        status = describe_status(event.session_status)
        lines.append(f"automatic message from {event.peer_id}; session {status}")
        return lines
    if event.session_status in (SessionStatus.TIMED_OUT, SessionStatus.FAILED):
        lines.append(f"  {describe_status(event.session_status)}")
    return lines


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------


def state_path(state_directory: str, user_id: str) -> Path:
    """Where a user's state file lives."""
    return Path(state_directory) / f"{user_id}.json"


def load_account(arguments: argparse.Namespace) -> tuple[Account, ServerClient]:
    """Load the user's saved state and connect to their server."""
    account = load_state(state_path(arguments.state_dir, arguments.user), Account)
    return account, ServerClient(arguments.server or account.server_url, account.token)


def save_account(arguments: argparse.Namespace, account: Account) -> None:
    """Save the user's state after a command changed it."""
    save_state(account, state_path(arguments.state_dir, arguments.user))


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def command_register(arguments: argparse.Namespace) -> None:
    """Create a new identity and register it with the server."""
    path = state_path(arguments.state_dir, arguments.user)
    if path.exists():
        raise PQSignalError(f"{arguments.user} is already registered on this device")
    server = ServerClient(arguments.server or DEFAULT_SERVER_URL)
    account = create_account(arguments.user, server, time.time())
    save_account(arguments, account)
    print(f"registered {arguments.user} with {server.base_url}")


def command_send(arguments: argparse.Namespace) -> None:
    """Send one text message."""
    account, server = load_account(arguments)
    now = time.time()
    maintain(account, server, now)
    payload = send_text(
        account, server, arguments.peer, arguments.text, now, arguments.accept_new_identity
    )
    server.send_message(arguments.peer, payload)
    save_account(arguments, account)
    print(f"sent to {arguments.peer}")


def command_inbox(arguments: argparse.Namespace) -> None:
    """Receive and show every waiting message."""
    account, server = load_account(arguments)
    now = time.time()
    maintain(account, server, now)
    events = check_inbox(account, server, now)
    save_account(arguments, account)
    if not events:
        print("no new messages")
    for event in events:
        for line in format_event(event):
            print(line)


def command_status(arguments: argparse.Namespace) -> None:
    """List sessions and their authentication status."""
    account, server = load_account(arguments)
    maintain(account, server, time.time())
    save_account(arguments, account)
    one_time, pq_one_time = server.count_prekeys()
    print(f"{account.user_id}: prekeys left on the server:")
    print(f"  {one_time} one-time, {pq_one_time} post-quantum one-time")
    for peer_id, sessions in account.sessions.sessions.items():
        active_id = account.sessions.active_session_ids.get(peer_id)
        for session in sessions.values():
            marker = "*" if session.session_id == active_id else " "
            print(
                f" {marker} {peer_id}  session {session.session_id.hex()[:12]}  "
                f"{describe_status(session.status)}"
            )


def command_safety(arguments: argparse.Namespace) -> None:
    """Show the safety number and QR payload for comparing identities with a contact."""
    account, _ = load_account(arguments)
    peer = account.known_identities.get(arguments.peer)
    if peer is None:
        raise PQSignalError(f"no identity known for {arguments.peer}; exchange a message first")
    print(f"safety number with {arguments.peer}:")
    print(f"  {format_safety_number(account.identity.public, peer)}")
    print("QR payload (contains both full 512-bit fingerprints):")
    print(f"  {build_safety_qr_payload(account.identity.public, peer).hex()}")


async def run_chat(arguments: argparse.Namespace, account: Account, server: ServerClient) -> None:
    """Live chat over a WebSocket: typed lines are sent, incoming messages are shown."""
    loop = asyncio.get_running_loop()
    async with server.live_connection() as live:
        print(f"chatting with {arguments.peer}. Type a message and press Enter; Ctrl-D quits.")

        async def receive_forever() -> None:
            while True:
                delivered = await live.receive()
                if isinstance(delivered, str):
                    print(f"server: {delivered}")
                    continue
                event = process_incoming(account, delivered, time.time())
                await live.acknowledge([delivered.message_id])
                if event.automatic_reply is not None:
                    await live.send(event.peer_id, event.automatic_reply)
                for line in format_event(event):
                    print(line)
                save_account(arguments, account)

        receiver = asyncio.create_task(receive_forever())
        try:
            while True:
                line = await loop.run_in_executor(None, sys.stdin.readline)
                if line == "":
                    break
                text = line.rstrip("\n")
                if not text:
                    continue
                payload = send_text(account, server, arguments.peer, text, time.time())
                await live.send(arguments.peer, payload)
                save_account(arguments, account)
        finally:
            receiver.cancel()


def command_chat(arguments: argparse.Namespace) -> None:
    """Start an interactive chat."""
    account, server = load_account(arguments)
    maintain(account, server, time.time())
    try:
        asyncio.run(run_chat(arguments, account, server))
    finally:
        save_account(arguments, account)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Define the command-line options and commands."""
    parser = argparse.ArgumentParser(prog="pqsignal", description="PQ-Signal client")
    parser.add_argument("--user", required=True, help="your user ID")
    parser.add_argument("--server", default=None, help=f"server URL (default {DEFAULT_SERVER_URL})")
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIRECTORY, help="where keys are kept")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("register", help="create your identity").set_defaults(run=command_register)

    send = commands.add_parser("send", help="send one message")
    send.add_argument("peer")
    send.add_argument("text")
    send.add_argument(
        "--accept-new-identity",
        action="store_true",
        help="continue even though the contact's identity keys changed",
    )
    send.set_defaults(run=command_send)

    commands.add_parser("inbox", help="receive waiting messages").set_defaults(run=command_inbox)
    commands.add_parser("status", help="show sessions").set_defaults(run=command_status)

    safety = commands.add_parser("safety", help="show the safety number with a contact")
    safety.add_argument("peer")
    safety.set_defaults(run=command_safety)

    chat = commands.add_parser("chat", help="interactive chat")
    chat.add_argument("peer")
    chat.set_defaults(run=command_chat)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run one command. Returns the process exit code."""
    arguments = build_parser().parse_args(argv)
    try:
        arguments.run(arguments)
    except (PQSignalError, StateFileError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_FAILURE
    return 0


if __name__ == "__main__":
    sys.exit(main())
