# PQ-Signal

A Signal-style end-to-end encrypted messenger that is **post-quantum secure in every layer**,
authentication included. It uses the NIST post-quantum standards ML-KEM (FIPS 203) and ML-DSA
(FIPS 204), combined with classical X25519 and Ed25519, so it is never weaker than classical Signal.

It comes with a relay server, a command-line client, a demo website with two "phones" and a
quantum-attacker console, an attack simulator, a ProVerif model and benchmarks.

## What it protects against

| Property | How |
|---|---|
| Harvest now, decrypt later | ML-KEM-1024 in the handshake and ML-KEM-768 in every ratchet step |
| Impersonating the receiver (Bob) | Alice encapsulates to Bob's ML-KEM identity key, so only the real Bob can read her first message |
| Impersonating the sender (Alice) | Alice is confirmed post-quantum after one round trip; until then her messages show as **UNVERIFIED** and get verified retroactively |
| Stolen session state | Forward secrecy and post-compromise security: every ratchet step mixes in a fresh DH **and** ML-KEM secret |
| Deniability | No signature covers conversation data (ML-DSA signs prekeys only) |

## What's in the repository

```
pqsignal/      the protocol library: primitives (KEM, signatures, DH, AEAD, KDF), keys,
               handshake, double ratchet, sessions, safety-number fingerprints
server/        the untrusted relay server (FastAPI + WebSocket + SQLite)
client/        the command-line client and a scripted demo
ui/            the demo website: device app (a phone) and the quantum-attacker console
simulator/     the quantum-attacker simulator and a classical (PQ-off) variant to compare against
proverif/      the ProVerif model of the handshake and its runner
bench/         message sizes and speed, classical vs post-quantum
tests/         pytest suite, with official test vectors (RFC, NIST CAVP/ACVP, Wycheproof) in tests/vectors/
stubs/         type stubs for liboqs-python
Dockerfile, docker-compose.yml   everything pinned (Python, liboqs 0.16.0, ProVerif 2.05)
Makefile       shortcuts for running without Docker
```

## Getting started

### Option 1: Docker (recommended)

You need Docker (Docker Desktop or Colima).

```bash
docker compose build        # the first build compiles liboqs and ProVerif, so it takes a while
```

> **Colima users:** if the build fails with `docker-credential-desktop: executable file not found`,
> remove the `"credsStore": "desktop"` line from `~/.docker/config.json`.

### Option 2: Locally, without Docker

You need Python 3.11 or newer, CMake and a C compiler.

```bash
make setup        # builds the pinned liboqs into .liboqs/, creates .venv, installs the packages
make check        # lint, type check and run the tests to confirm everything works
```

The code only uses the pinned liboqs build in `.liboqs/` (or `OQS_INSTALL_PATH`); it never downloads
one on its own.

## Running it

### The demo website

```bash
docker compose up -d server attacker device-a device-b
```

Without Docker, run each of these in its own terminal: `make server`, `make attacker`,
`make device-a`, `make device-b`.

Then open three browser windows:

| Address | What it is |
|---|---|
| http://localhost:8081 | **Device A**, a phone. Create an account (e.g. `alice`, password of 8+ characters) |
| http://localhost:8082 | **Device B**, another phone. Create an account (e.g. `bob`) |
| http://localhost:8080 | **Quantum attacker console**: see what the network carries, run Shor, try attacks |

Chat between the two devices. The `</>` button in a chat opens **Under the hood**, which shows the
handshake, ratchet and confirmation step by step. Each device keeps only its own user's keys,
encrypted under that user's password.

**Tip:** to see a message arrive **UNVERIFIED**, log the sender out right after sending. Their
confirmation is sent when they log back in, and the message flips to verified.

### The scripted chat demo

```bash
docker compose up -d server
docker compose run --rm demo
```

(Locally: `make server` in one terminal, `make demo` in another.)

It walks through Alice writing to an offline Bob, Bob's automatic reply, Alice's confirmation,
matching safety numbers, and an attacker with Alice's classical keys failing to impersonate her.

### Command-line chat

```bash
docker compose run --rm alice register
docker compose run --rm bob register
docker compose run --rm alice send bob "Hi Bob"
docker compose run --rm bob inbox          # shows [UNVERIFIED] alice: Hi Bob, auto-reply sent
docker compose run --rm alice inbox        # Alice's confirmation is sent automatically
docker compose run --rm bob inbox          # Bob's session is now confirmed
docker compose run --rm alice safety bob   # safety number and QR payload
docker compose run --rm alice chat bob     # live chat (Ctrl-D quits)
```

Locally: `.venv/bin/python -m client.cli --user alice register`, and so on. Each user's keys and
sessions are stored in `client_state/<user>.json`.

### Tests, attack simulator, ProVerif and benchmarks

| Task | Docker | Local |
|---|---|---|
| Lint, type check and tests | `docker compose run --rm tests` | `make check` |
| All six attacks, PQ off vs on | `docker compose run --rm simulator` | `make simulate` |
| ProVerif security proofs | `docker compose run --rm proverif` | `make proverif` (uses Docker) |
| Sizes and timings | `docker compose run --rm bench` | `make bench` |

To run a single attack: `docker compose run --rm simulator python -m simulator --mode replay --pq on`.

## Results

**Tests:** 479 tests, with `ruff`, `black` and `mypy --strict` clean, including official vectors
from RFC 7748, RFC 8032, RFC 5869, RFC 4231, NIST CAVP, Wycheproof and NIST ACVP.

**Attack simulator:**

| Attack | PQ off | PQ on |
|---|---|---|
| Harvest now, decrypt later | succeeded (13 of 13 messages read) | blocked (0 read) |
| Impersonate Bob | succeeded | blocked |
| Impersonate Alice | succeeded | contained (UNVERIFIED, reply unreadable) |
| State theft | succeeded (12 of 12 later messages) | contained (2 of 12, then locked out) |
| Replay | succeeded | blocked |
| Downgrade | succeeded | blocked |

**ProVerif:** 10 of 10 checks pass. Against an attacker who knows every classical key, both first
messages stay secret and authentication holds in both directions.

**Sizes:** prekey bundle about 15 KB, first message about 8.8 KB, message header about 2.3 KB.

## Known limitations

- Alice's first messages are only classically authenticated until her confirmation arrives (they
  show as unverified, and an impostor can never read Bob's replies).
- Offline deniability only.
- No metadata protection, group chats or multiple devices per user.
- The command-line client stores private keys unencrypted on disk.
- Trust in identities rests on comparing safety numbers.
