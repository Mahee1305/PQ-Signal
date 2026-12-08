"""The Quantum Attacker console: the network, Shor, the attacks, and the evidence.

    PQSIGNAL_SERVER_URL=http://127.0.0.1:8000 \\
        uvicorn ui.attacker_app:create_default_app --factory --port 8080

It plays the attacker of our threat model, who controls the network and has
a quantum computer (modelled by the Shor oracle):

* The network tap: devices use http://<this app>/relay as their server. The
  tap forwards every request unchanged and records what passes, which is
  everything a network attacker sees.
* Run Shor: a typed conversation is recorded with the classical protocol and
  with PQ-Signal, then the attacker tries to read each message.
* The attack lab: the six simulator attacks, and a live impersonation of a
  simulated victim ("dave") towards a real device.
* The evidence: ProVerif results, official test vectors and sizes.
"""

import asyncio
import base64
import json
import os
import shutil
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from bench.bench import measure_sizes
from client.messenger import Account, create_account
from client.net import ServerClient
from pqsignal.constants import (
    CIPHERTEXT_PREVIEW_BYTES,
    CONTENT_TYPE_TEXT,
    DEFAULT_SERVER_URL,
    MESSAGE_KIND_INITIAL,
)
from pqsignal.encoding import decode_fields
from pqsignal.errors import EncodingError, NetworkError, PQSignalError
from pqsignal.keys import IdentityKeyPair, new_prekey_store
from pqsignal.messages import parse_bundle
from pqsignal.session import SessionStore, encrypt_for_peer, receive_message, start_session_as_alice
from proverif.run_models import VARIANTS, run_all
from simulator.attacks import ATTACKS
from simulator.harvest import Recording, break_message, impostor_from_oracle, record_conversation
from simulator.oracle import recording_classical_keys

STATIC_DIRECTORY = Path(__file__).parent / "static"
FORWARDED_HEADERS = ("authorization", "content-type")
WIRE_FIELD_COUNT = 3
MAX_TRAFFIC_RECORDS = 300
VICTIM_NAME = "dave"
VICTIM_PREKEYS = 3
MAX_NAME_ATTEMPTS = 50
BEARER_PREFIX = "Bearer "
HTTP_BAD_REQUEST = 400

OFFICIAL_VECTORS = [
    "RFC 7748: X25519",
    "RFC 8032: Ed25519",
    "RFC 5869 and Wycheproof: HKDF",
    "RFC 4231: HMAC-SHA-512",
    "NIST CAVP and Wycheproof: AES-256-GCM",
    "NIST ACVP: ML-KEM key generation, decapsulation, key checks",
    "NIST ACVP: ML-DSA-87 signature verification",
]


@dataclass(frozen=True)
class TrafficRecord:
    """One message seen on the network: only what any eavesdropper could see."""

    at: float
    sender: str
    recipient: str
    kind: str
    size: int
    preview: str
    forged: bool = False


@dataclass
class Impersonation:
    """A running impersonation: the victim's real account and the attacker's impostor."""

    victim: Account
    target: str
    impostor: IdentityKeyPair
    impostor_sessions: SessionStore
    log: list[str] = field(default_factory=list)


class ScriptLine(BaseModel):
    """A conversation for the Run Shor tab, one "alice: text" line at a time."""

    script: str


class BreakRequest(BaseModel):
    """Which recorded message to attack."""

    pq_enabled: bool
    index: int


class ImpersonationRequest(BaseModel):
    """Who to target, and what the forged message says."""

    target: str
    text: str


def describe_kind(payload: bytes) -> str:
    """Tell a first message (with handshake prefix) from a normal one. Public data."""
    try:
        kind = decode_fields(payload, WIRE_FIELD_COUNT)[0]
    except EncodingError:
        return "unreadable"
    return "handshake + message" if kind == MESSAGE_KIND_INITIAL else "message"


def parse_script(script: str) -> list[tuple[str, str]]:
    """Turn lines like "alice: hello" into (speaker, text) pairs."""
    lines = []
    for raw_line in script.splitlines():
        if not raw_line.strip():
            continue
        speaker, separator, text = raw_line.partition(":")
        if not separator or not text.strip():
            raise ValueError(f"expected 'alice: text' or 'bob: text', got {raw_line!r}")
        lines.append((speaker.strip().lower(), text.strip()))
    return lines


class AttackerConsole:
    """Everything the attacker has seen and is doing."""

    def __init__(self, server_url: str, http_client: httpx.Client | None = None) -> None:
        self.server_url = server_url
        self.http = http_client or httpx.Client(base_url=server_url, timeout=30.0)
        self.tokens: dict[str, str] = {}
        self.traffic: list[TrafficRecord] = []
        self.recordings: dict[bool, Recording] = {}
        self.impersonation: Impersonation | None = None
        self._lock = threading.Lock()

    def _server(self, token: str | None = None) -> ServerClient:
        return ServerClient(self.server_url, token, http_client=self.http)

    # -- the network tap ---------------------------------------------------------

    def forward(
        self, method: str, path: str, query: str, headers: dict[str, str], body: bytes
    ) -> httpx.Response:
        """Pass one request to the real server, unchanged, and record what it shows."""
        url = f"/{path}" + (f"?{query}" if query else "")
        response = self.http.request(method, url, headers=headers, content=body)
        with self._lock:
            self._observe(method, path, headers, body, response)
        return response

    def _observe(
        self, method: str, path: str, headers: dict[str, str], body: bytes, response: httpx.Response
    ) -> None:
        """Learn who is who from registrations, and record every message sent."""
        if response.status_code >= httpx.codes.BAD_REQUEST:
            return
        if method == "POST" and path == "register":
            self.tokens[response.json()["token"]] = json.loads(body)["user_id"]
        elif method == "POST" and path == "messages":
            request = json.loads(body)
            token = headers.get("authorization", "").removeprefix(BEARER_PREFIX)
            payload = base64.b64decode(request["payload"])
            self._record(self.tokens.get(token, "unknown"), request["recipient"], payload, False)

    def _record(self, sender: str, recipient: str, payload: bytes, forged: bool) -> None:
        self.traffic.append(
            TrafficRecord(
                at=time.time(),
                sender=sender,
                recipient=recipient,
                kind=describe_kind(payload),
                size=len(payload),
                preview=payload[:CIPHERTEXT_PREVIEW_BYTES].hex(),
                forged=forged,
            )
        )
        del self.traffic[:-MAX_TRAFFIC_RECORDS]

    # -- Run Shor ------------------------------------------------------------------

    def record(self, script: str) -> dict[str, list[dict[str, Any]]]:
        """Record the same conversation with both protocols."""
        lines = parse_script(script)
        with self._lock:
            self.recordings = {pq: record_conversation(lines, pq) for pq in (False, True)}
            return {
                ("pq" if pq else "classical"): [
                    {
                        "index": index,
                        "sender": message.sender,
                        "receiver": message.receiver,
                        "size": len(message.data),
                        "preview": message.data[:CIPHERTEXT_PREVIEW_BYTES].hex(),
                        "automatic": message.automatic,
                    }
                    for index, message in enumerate(recording.messages)
                ]
                for pq, recording in self.recordings.items()
            }

    def break_recorded(self, pq_enabled: bool, index: int) -> dict[str, Any]:
        """Run Shor on one recorded message."""
        with self._lock:
            recording = self.recordings.get(pq_enabled)
            if recording is None:
                raise ValueError("record a conversation first")
            return asdict(break_message(recording, index))

    # -- live impersonation ---------------------------------------------------------

    def start_impersonation(self, target: str, text: str) -> list[str]:
        """Create the victim "dave", recover his classical keys with Shor, and write to
        `target`'s real device as him."""
        with self._lock:
            with recording_classical_keys() as oracle:
                victim = self._register_victim()
            impostor = impostor_from_oracle(victim.identity.public, oracle)
            server = self._server(victim.token)
            raw = server.fetch_bundle(target)
            bundle = parse_bundle(
                raw.identity, raw.signed_prekey, raw.one_time_prekey, raw.pq_prekey
            )
            sessions = SessionStore()
            start_session_as_alice(sessions, impostor, bundle, time.time())
            forged = encrypt_for_peer(sessions, target, CONTENT_TYPE_TEXT, text.encode())
            server.send_message(target, forged)
            self._record(victim.identity.user_id, target, forged, forged=True)
            self.impersonation = Impersonation(victim, target, impostor, sessions)
            self.impersonation.log = [
                f"Created the victim {victim.identity.user_id} (a simulated user).",
                "Shor recovered his X25519 and Ed25519 private keys from his public keys.",
                "Built an impostor: his classical keys, but the attacker's own ML-KEM and "
                "ML-DSA keys (Shor cannot recover his).",
                f"Sent {target} a forged first message as {victim.identity.user_id}.",
                f"Look at {target}'s device: the message is marked UNVERIFIED.",
            ]
            return self.impersonation.log

    def _register_victim(self) -> Account:
        """Register a fresh victim account, adding a number if the name is taken."""
        for attempt in range(MAX_NAME_ATTEMPTS):
            name = VICTIM_NAME if attempt == 0 else f"{VICTIM_NAME}{attempt + 1}"
            try:
                return create_account(
                    name, self._server(), time.time(), VICTIM_PREKEYS, VICTIM_PREKEYS
                )
            except NetworkError:
                continue
        raise PQSignalError("could not register a victim account")

    def check_impersonation(self) -> list[str]:
        """Collect the target's automatic reply and try to read it as the impostor."""
        with self._lock:
            run = self.impersonation
            if run is None:
                raise ValueError("start an impersonation first")
            server = self._server(run.victim.token)
            delivered = server.fetch_inbox()
            if not delivered:
                run.log.append(f"No reply from {run.target} yet (is their device logged in?).")
            scratch = new_prekey_store(run.impostor, time.time(), 0, 0)
            for item in delivered:
                try:
                    receive_message(
                        run.impostor_sessions,
                        run.impostor,
                        scratch,
                        item.sender,
                        item.payload,
                        time.time(),
                    )
                    run.log.append(f"Read {run.target}'s reply. THIS SHOULD NOT HAPPEN.")
                except PQSignalError as error:
                    run.log.append(
                        f"Cannot read {run.target}'s reply ({type(error).__name__}): it is "
                        "protected by SS3, which needs the victim's real ML-KEM identity key."
                    )
            server.acknowledge([item.message_id for item in delivered])
            if delivered:
                run.log.append(
                    f"Now press “Skip 24 h” on {run.target}'s device: the session times "
                    "out and shows the impersonation warning."
                )
            return run.log

    # -- evidence ------------------------------------------------------------------------

    def evidence(self) -> dict[str, Any]:
        """ProVerif expectations, official vectors and sizes."""
        return {
            "proverif_available": shutil.which("proverif") is not None,
            "proverif": [
                {
                    "model": variant.name,
                    "check": expectation.description,
                    "expected": expectation.verdict,
                }
                for variant in VARIANTS
                for expectation in variant.expectations
            ],
            "vectors": OFFICIAL_VECTORS,
            "sizes": [
                {"item": row.item, "classical": row.classical, "post_quantum": row.post_quantum}
                for row in measure_sizes()
            ],
        }


def create_app(console: AttackerConsole) -> FastAPI:
    """Build the attacker console around one AttackerConsole."""
    app = FastAPI(title="PQ-Signal quantum attacker console")
    app.state.console = console
    app.mount("/static", StaticFiles(directory=STATIC_DIRECTORY), name="static")

    def run(action: Any, *arguments: Any) -> Any:
        try:
            return action(*arguments)
        except (ValueError, PQSignalError) as error:
            raise HTTPException(HTTP_BAD_REQUEST, str(error)) from error

    @app.get("/")
    def page() -> FileResponse:
        return FileResponse(STATIC_DIRECTORY / "attacker.html")

    @app.api_route("/relay/{path:path}", methods=["GET", "POST", "PUT"])
    async def relay(path: str, request: Request) -> Response:
        """The tap: forward to the real server and record what passes."""
        headers = {
            name: value for name, value in request.headers.items() if name in FORWARDED_HEADERS
        }
        response = await asyncio.to_thread(
            console.forward, request.method, path, request.url.query, headers, await request.body()
        )
        return Response(
            content=response.content,
            status_code=response.status_code,
            media_type=response.headers.get("content-type"),
        )

    @app.get("/api/traffic")
    def traffic() -> list[dict[str, Any]]:
        return [asdict(record) for record in reversed(console.traffic)]

    @app.post("/api/shor/record")
    def record(script: ScriptLine) -> dict[str, list[dict[str, Any]]]:
        return dict(run(console.record, script.script))

    @app.post("/api/shor/break")
    def break_recorded(request: BreakRequest) -> dict[str, Any]:
        return dict(run(console.break_recorded, request.pq_enabled, request.index))

    @app.post("/api/attacks/{mode}")
    def attack(mode: str, pq_enabled: bool) -> dict[str, Any]:
        if mode not in ATTACKS:
            raise HTTPException(HTTP_BAD_REQUEST, "unknown attack")
        result = ATTACKS[mode](pq_enabled)
        return {
            "mode": result.mode,
            "pq_enabled": result.pq_enabled,
            "outcome": result.outcome.name.lower(),
            "outcome_text": result.outcome.value,
            "summary": result.summary,
            "details": list(result.details),
        }

    @app.post("/api/impersonation/start")
    def start_impersonation(request: ImpersonationRequest) -> list[str]:
        return list(run(console.start_impersonation, request.target.strip().lower(), request.text))

    @app.post("/api/impersonation/check")
    def check_impersonation() -> list[str]:
        return list(run(console.check_impersonation))

    @app.get("/api/evidence")
    def evidence() -> dict[str, Any]:
        return console.evidence()

    @app.post("/api/evidence/proverif")
    def run_proverif() -> list[dict[str, str]]:
        if shutil.which("proverif") is None:
            raise HTTPException(HTTP_BAD_REQUEST, "ProVerif is installed in the Docker image only")
        return [
            {"model": r.variant, "check": r.description, "expected": r.expected, "actual": r.actual}
            for r in run_all()
        ]

    return app


def create_default_app() -> FastAPI:
    """Factory for uvicorn: the real server's address comes from PQSIGNAL_SERVER_URL."""
    return create_app(AttackerConsole(os.environ.get("PQSIGNAL_SERVER_URL", DEFAULT_SERVER_URL)))
