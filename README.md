# PQ-Signal

A Signal-style end-to-end encrypted messenger that is **post-quantum secure in every layer**,
authentication included, built only from NIST-standard algorithms (FIPS 203 ML-KEM, FIPS 204 ML-DSA)
in hybrid with classical X25519 and Ed25519.

| Property | How |
|---|---|
| Secrecy against harvest-now-decrypt-later | ML-KEM-1024 in the handshake (CT1, CT2) and ML-KEM-768 in every ratchet step |
| Bob authenticated post-quantum, from the first message | CT2: encapsulation to Bob's ML-KEM identity key |
| Alice authenticated post-quantum, after one round trip | CT3 in Bob's first chain, plus Alice's confirmation tag; earlier messages are then verified retroactively |
| Forward secrecy and post-compromise security, post-quantum | KDF chains, plus a DH **and** an ML-KEM secret in every ratchet step |
| Offline deniability | no signature ever covers conversation data (ML-DSA signs prekeys only) |
| Never weaker than classical Signal | every X3DH Diffie-Hellman term is still in the key derivation |

**Start with [`docs/STUDY_GUIDE.md`](docs/STUDY_GUIDE.md).** It explains everything from scratch:
Python, cryptography, quantum threats, ML-KEM and ML-DSA, Signal, this design, the security analysis, a
map of the code and 85 viva questions with answers. Decisions taken during implementation are in
[`docs/decisions.md`](docs/decisions.md), and every module's interface is in
[`docs/interfaces.md`](docs/interfaces.md).

## Repository layout

```
pqsignal/      the protocol library (primitives, keys, handshake, ratchet, sessions)
server/        the untrusted relay server (FastAPI + WebSocket + SQLite)
client/        the command-line client and a scripted demo
simulator/     the quantum-attacker simulator and the frozen classical (PQ-off) variant
proverif/      the ProVerif model and its runner
bench/         size and speed measurements
tests/         pytest suite, with official test vectors in tests/vectors/
docs/          study guide, interface contracts, decision log
```

## Running with Docker (recommended)

Everything (Python 3.14, liboqs 0.16.0 built from source, ProVerif 2.05) is pinned in the
`Dockerfile`.

```bash
docker compose build                      # first build compiles liboqs and ProVerif
```

> **Colima users:** if the build stops with `docker-credential-desktop: executable file not found`,
> your `~/.docker/config.json` names Docker Desktop's credential helper. Either remove the
> `"credsStore": "desktop"` line, or build with a separate config that leaves it out:
> ```bash
> mkdir -p .build/docker-config
> echo '{"auths": {}, "currentContext": "colima"}' > .build/docker-config/config.json
> ln -sf ~/.docker/contexts .build/docker-config/contexts
> ln -sf ~/.docker/cli-plugins .build/docker-config/cli-plugins
> export DOCKER_CONFIG=$PWD/.build/docker-config
> ```

### The demo website (for presenting)

```bash
docker compose up -d server attacker device-a device-b
```

Then open three browser windows:

| Address | What it is |
|---|---|
| http://localhost:8081 | **Device A**: a phone. Create an account (e.g. `alice`, any password of 8+ characters) |
| http://localhost:8082 | **Device B**: another phone. Create an account (e.g. `bob`) |
| http://localhost:8080 | **Quantum Attacker console**: what the network carries, Run Shor, the attack lab, evidence |

Each device holds only its own user's keys, encrypted under that user's password (scrypt and AES-256-GCM).
The `</>` button in a chat opens **Under the hood**: the handshake, the ratchet and the confirmation,
step by step. Its contents are explained in Part 10 of the study guide, which also has the viva
storyboard.

**Tip:** to show a message arriving **UNVERIFIED**, log the sender out right after sending. Their
confirmation is sent the moment they log back in, and the message flips to verified.

Without Docker: `make server`, `make attacker`, `make device-a` and `make device-b`, each in its own
terminal.

### The chat demo

```bash
docker compose up -d server               # the relay server on port 8000
docker compose run --rm demo              # scripted walk-through (see below)
```

The demo shows:
- Alice writing to an offline Bob; her messages arrive **UNVERIFIED**;
- Bob's automatic reply (carrying CT3) and Alice's automatic confirmation;
- Bob's session becoming **CONFIRMED**, with the earlier messages verified retroactively;
- matching safety numbers;
- an attacker who has Alice's classical private keys (as Shor's algorithm would give) trying to
  impersonate her: the forged message shows as UNVERIFIED, the attacker can't read the reply, and the
  session ends with an impersonation warning.

### Interactive chat

Two terminals:

```bash
docker compose run --rm alice register
docker compose run --rm bob register
docker compose run --rm alice send bob "Hi Bob"
docker compose run --rm bob inbox          # [UNVERIFIED] alice: Hi Bob   (auto-reply sent)
docker compose run --rm alice inbox        # Alice's confirmation is sent automatically
docker compose run --rm bob inbox          # Bob's session is now confirmed
docker compose run --rm bob status
docker compose run --rm alice safety bob   # safety number and QR payload
docker compose run --rm alice chat bob     # live chat over the WebSocket (Ctrl-D quits)
```

### Tests, the attack simulator, ProVerif and the benchmarks

```bash
docker compose run --rm tests              # ruff, black --check, mypy --strict, pytest
docker compose run --rm simulator          # all six attacks, PQ off and PQ on
docker compose run --rm proverif           # the model and its two mutations, checked
docker compose run --rm bench              # sizes and timings, classical next to PQ
```

Single attacks: `docker compose run --rm simulator python -m simulator --mode replay --pq on`.

## Running locally (without Docker)

Python 3.11 or newer, CMake and a C compiler are needed.

```bash
make setup        # builds pinned liboqs into .liboqs/, creates .venv, installs pinned packages
make check        # ruff, mypy --strict, pytest, black --check
make server       # in one terminal
make demo         # in another
make simulate
make bench
make proverif     # ProVerif runs in Docker
```

The client: `.venv/bin/python -m client.cli --user alice register` (and so on, as above). Each user's
keys and sessions are stored in `client_state/<user>.json`.

liboqs-python would normally download and compile liboqs by itself the first time it is imported.
PQ-Signal refuses to let that happen (see `pqsignal/primitives/liboqs_loader.py`): it uses the pinned
build in `.liboqs/` or `OQS_INSTALL_PATH`, and otherwise stops with a clear error.

## Results

Measured on an Apple M2 (local Python 3.14). Explanations of every result are in the study guide
(parts 7 and 9) and in `docs/decisions.md`.

**Tests:** 479 tests (478 locally, plus the ProVerif check that runs in Docker), with `ruff`, `black` and
`mypy --strict` clean. They include official vectors from RFC 7748, RFC 8032, RFC 5869, RFC 4231, NIST
CAVP (AES-GCM), Wycheproof (HKDF-SHA-512, AES-GCM) and NIST ACVP (ML-KEM key generation, decapsulation
and key checks; ML-DSA-87 verification).

**Attack simulator:**

| attack | PQ off | PQ on |
|---|---|---|
| harvest now, decrypt later | succeeded (13 of 13 messages read) | blocked (0 read) |
| impersonate Bob | succeeded | blocked (forged ML-DSA rejected; SS2 unknown) |
| impersonate Alice | succeeded | contained (UNVERIFIED, reply unreadable, timed out) |
| state theft | succeeded (12 of 12 later messages) | contained (2 of 12, then locked out) |
| replay | succeeded | blocked |
| downgrade | succeeded (no PQ to remove) | blocked |

**ProVerif** (`python -m proverif.run_models`, about 30 seconds): 10 of 10 checks as expected. Against an
attacker who knows every classical key and Bob's PQ prekey, both first messages stay secret and
injective agreement holds in both directions; both confirmation events are reachable (so the proofs are
not vacuous). Removing SS3 lets an impostor read Bob's reply and confirm; sending CT2 to the prekey
instead of Bob's identity key lets a fake Bob read Alice's message.

**Sizes:** prekey bundle 15,318 bytes (15,238 of raw keys and signatures); first message about 8.8 KB;
message header 2,345 bytes (3,913 on Bob's first chain, 1,257 on Alice's first chain).

## Known limitations

- Alice's first messages are only classically authenticated until her confirmation arrives (they are
  shown as unverified; an impostor can never read Bob's replies).
- Offline deniability only; a judge cooperating with Bob in real time breaks online deniability.
- The last-resort PQ prekey gives weaker forward secrecy than one-time prekeys (and needs the replay
  table).
- Automatic replies reveal when a user is online. No metadata protection, groups or multiple devices.
- Private keys are stored unencrypted on disk; Python cannot reliably wipe secrets from memory.
- Identity trust rests on comparing safety numbers (otherwise, trust on first use of the server).
