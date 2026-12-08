# Decision log

Every decision that the specification and workplan did not already fix is recorded here, with the
reason. The newest entries are at the bottom.

## Decisions carried over from the approved workplan

| Topic | Decision |
|---|---|
| Repeated initial prefix | Bob looks a session up by `prefix_id = SHA-512(prefix bytes)` before doing any handshake work. The replay check runs only when no session is found. |
| Second session from a peer | Sessions are stored per peer and keyed by the transcript hash T, and never merged. An unconfirmed session never replaces a confirmed active one. At most `MAX_UNCONFIRMED_SESSIONS_PER_PEER` unconfirmed sessions per peer. |
| Missing confirmation tag | A tag is required only on Alice's first chain after CT3, which Bob sees as his second receiving chain. A failed decryption never changes state or moves a session to FAILED. The impersonation alarm is TIMED_OUT. |
| Prekey rotation and replay | The previous SPK and PQSPK are kept for a grace period. Each PQSPK has its own replay table, deleted together with its private key. |
| Bundle size | 15,238 raw key and signature bytes with one PQ prekey (the earlier 21.5 KB figure counted two PQ prekeys). |
| Automatic messages | Trigger constants in `constants.py`: reply on a new session, confirm on CT3, optional auto-heal. |
| ML-KEM and ML-DSA vectors | Deterministic operations are tested against NIST ACVP; everything else is cross-checked against an independent implementation. |
| Ratchet name | The design is the Double Ratchet with ML-KEM in each DH ratchet step, not Signal's Triple Ratchet. |
| PQ-off variant | A frozen, separate copy of the classical protocol with its own version byte. The real code has no PQ-off switch. |
| Owner of `session.py` | Member 2 (handshake owner), reviewed by Member 1. |

## Decisions made during implementation

### Project location
PQ-Signal lives in its own folder (`~/Desktop/PQ-Signal`), separate from the unrelated SEDP project.

### Python version: 3.14
The specification requires Python 3.11 or newer. The development machine is an Apple M2, and its only
native (arm64) Python is 3.14. The Anaconda Python there is an x86_64 build running under Rosetta, which
could not link liboqs. The Docker image uses the same Python (`python:3.14-slim-bookworm`), so local runs
and container runs behave the same. The code uses no 3.14-only features, and the tool configuration
targets 3.11.

### liboqs 0.16.0, built from source with only our three algorithms
liboqs is compiled from the pinned `0.16.0` tag with `OQS_MINIMAL_BUILD` set to ML-KEM-768,
ML-KEM-1024 and ML-DSA-87, and without OpenSSL (`OQS_USE_OPENSSL=OFF`), so the library is
self-contained. liboqs-python is pinned to the matching `0.16.0.2`.

### No automatic liboqs download
If liboqs-python can't find liboqs, it silently downloads and compiles it from GitHub *at import
time*. Downloading and building cryptographic code during an import is a supply-chain risk, and it
happened once by accident during setup (the stray copy was deleted). `primitives/liboqs_loader.py` now
points liboqs-python at the project's pinned build (or at `OQS_INSTALL_PATH`), and raises a clear
`ImportError` if none is found.

### Pinned library versions
All Python dependencies are pinned to exact versions in `requirements.txt` and
`requirements-dev.txt`. They were installed together and the full test suite passes with them.

### Interface contracts as a document
The agreed signatures are written in `docs/interfaces.md` rather than as stub modules, which would have
been replaced line by line immediately. The implementation follows that file.

### Tests live in `tests/`
Following the code layout in the specification, tests are in `tests/`, with one test file per module
(`tests/test_<module>.py`). The official vectors are in `tests/vectors/`.

### Official test vectors are trimmed copies
Full vector files are large (the ACVP files are several MB). `tests/vectors/` holds a representative
subset of each, extracted unchanged from the official sources listed in `tests/vectors/README.md`.
Note: RFC 4231 test case 3 omits the `=` after "Key"; the extraction handles this.

### ML-KEM key generation can use ACVP vectors
liboqs-python 0.16 exposes seeded key generation (`generate_keypair_seed`), so the ACVP key-generation
vectors (seed `d || z`) are tested directly. Encapsulation remains randomised in the API, so the ACVP
encapsulation cases are used as decapsulation checks (decapsulating their ciphertext must give their
key), and encapsulation is cross-checked against `kyber-py`.

### ML-KEM encapsulation-key check implemented in our code
FIPS 203 requires checking that an encapsulation key decodes to coefficients below q = 3329. liboqs
performs this check too, but we also implement it in `kem.py`. It's short, it's tested against the
ACVP `encapsulationKeyCheck` vectors, and it means the check is visible and explainable rather than
hidden inside the C library.

### HKDF written with the standard library's HMAC
HKDF's two steps (extract and expand) are written out in `kdf.py` using Python's `hmac` module, so the
code matches the study guide line by line. RFC 5869 and Wycheproof vectors confirm it is correct.

### Build order: the classical protocol was written directly as the frozen variant
The workplan's first protocol step was a classical X3DH and Double Ratchet, to be frozen afterwards as
the PQ-off variant. It was written directly as the self-contained `simulator/classical_variant.py`, and
its end-to-end test runs through the real relay server. The PQ protocol in `pqsignal/` was then built
step by step (CT1, then CT2/CT3 and confirmation, then ML-KEM in the ratchet), with every step's tests
passing before the next started. The result is the same: a frozen classical copy, and no PQ-off switch
in the real code.

### The command-line client was built once the session layer existed
The CLI depends on the session API (confirmation states, automatic replies), so it was built with the
confirmation step rather than first. The earlier demos drove the protocol through the live server with
scripts.

### The server stores prekeys as opaque blobs
The server never parses a key. It stores and hands out the encoded prekey blobs, so it needs no
protocol knowledge, and the same server works for the classical variant.

### HTTP mailbox endpoints beside the WebSocket
`POST /messages`, `GET /messages` and `POST /messages/ack` let the `send` and `inbox` commands work
without a live connection. Messages stay queued until the recipient acknowledges them, so a dropped
connection never loses one. The `chat` command uses the WebSocket.

### Normal messages are matched to a session by trial decryption
A normal message doesn't name its session. The receiver tries the peer's open sessions, active one
first. A failed attempt changes nothing, because decryption works on a copy of the state.

### A timed-out session can still be confirmed
TIMED_OUT is a warning, not a verdict: a real Alice who was simply offline for a long time can still
confirm. FAILED is final.

### Alice's side of a session
On Alice's side, the status becomes CONFIRMED when the first message from Bob decrypts (only Bob can
produce it, because only he has SS2). Bob's messages are always shown as verified to Alice.

### Contact identity keys are remembered (trust on first use)
The client records each contact's identity keys the first time it sees them. If a bundle later shows
different keys, `send` stops with `IdentityChangedError` unless the user passes `--accept-new-identity`.
An incoming new session with changed keys is shown with a warning.

### Local state is JSON, never pickle
The client state (keys, prekeys, sessions) is saved as JSON through a small converter driven by the
dataclass type hints, because loading a tampered pickle file can run arbitrary code. The file is written
atomically with owner-only permissions. Private keys are not encrypted on disk; that is a stated
limitation.

### The simulator plays the malicious server in-process
The workplan suggested a hook inside the server. Instead, the attacks run the real protocol code
in-process, and the attacker code itself acts as the server (handing out forged bundles, replaying and
relabelling messages). The real server then needs no attack hooks at all, and each attack is a plain,
deterministic function that a test can run.

### How the oracle obtains private keys
Inside `recording_classical_keys()`, the two classical key-generation functions are temporarily
replaced by versions that also record the key pairs they return. The real code calls these functions
through their module (`dh.generate_x25519_keypair()`), so the replacement is seen everywhere. The
originals are always restored, and a test checks that the real code never imports the simulator.

### The passive follower
The harvest-now-decrypt-later and state-theft attacks use a follower that recomputes every ratchet step
from public headers, with the oracle for X25519 and stolen state for everything else. It stops (locked
out) as soon as a step needs an ML-KEM secret it doesn't have.

### Post-compromise security timing, stated precisely
A stolen state holds the newest ratchet keys of both directions. So the thief can still read the next
new chain in each direction, and is then locked out for good. The tests and simulator check exactly
this (the simulator reads 2 of 12 later messages). The study guide states it this way too.

### What the ProVerif model showed about CT2
Because Bob's PQ prekeys carry ML-DSA signatures, SS1 alone authenticates Bob while the prekey's secret
is safe. CT2's distinct contribution is keeping Bob authenticated when a prekey secret is compromised.
The model therefore gives the attacker Bob's PQ prekey secret, and the "no CT2" mutation then finds the
impersonation attack.

### ProVerif model scope
The model covers the handshake, Bob's first ratchet step and Alice's confirmation, with unbounded
sessions. One-time prekeys are omitted: they are classical (known to a quantum attacker anyway), or
PQ, where the compromised PQ prekey already covers the worst case. The two mutations are generated from
the real model by exact text replacements, so they cannot drift out of sync.

### ProVerif: Diffie-Hellman left out of the key derivations
A first version modelled X25519 with the usual exponent equation, and gave the attacker every exponent.
ProVerif's saturation diverged (more than 11,000 clauses, with the queue still growing). Since the
quantum attacker knows every DH value, DH outputs add no secrecy or authentication against it, so
leaving them out of the derivations changes no answer. The classical public keys stay in the model as
public values bound into T. The model's header comment explains this.

### ProVerif: the no-CT2 mutation sends CT2 to the prekey
The first form of this mutation deleted SS2 from the session key. ProVerif then stalled at a fixed point
of its saturation (the same 800 clauses for over 15 minutes, also with a single Alice session). The
mutation now encapsulates CT2 to Bob's PQ prekey instead of his identity key. This removes exactly what
CT2 contributes (dependence on IKK_B) while keeping the model's structure. It produces the expected
attacks in about 10 seconds.

### ProVerif built from source, command line only
The opam package pulled in a GTK GUI library, which was extremely slow to compile on the development
machine (its Docker VM emulates x86_64 on an arm64 Mac). The image now compiles the official ProVerif
2.05 source release with `./build -nointeract` against Debian's `ocaml-nox`, which needs no GUI
libraries.

### Docker on the development machine
The machine's Docker client config names Docker Desktop's credential helper, which is not installed
with Colima, so builds failed before starting. Instead of editing the user's global config, the project's
build commands point `DOCKER_CONFIG` at `.build/docker-config`: an identical copy without the credential
helper. The README explains this.

### Benchmark note
ML-KEM encapsulation times include our Python FIPS 203 key check (a loop over 768 or 1024 coefficient
pairs), which is why encapsulation measures slower than key generation. The check is kept for its
clarity.

## The demo website

### One device app per user, plus an attacker console
Each user runs their own device app (its own process and container, its own state), so no process ever
holds two users' keys. The presenter's console is a separate app.

### Passwords protect the keys at rest
The device's state file is encrypted with AES-256-GCM under a key stretched from the password with
scrypt (N = 2^15, r = 8, p = 1). The username is in the associated data. This removes the limitation of
unencrypted private keys, for the website's devices. The CLI still stores plain JSON.

### The browser polls; the device polls the mailbox
The browser asks its device for updates every second, and the device checks the server's mailbox every
second in a background task. Polling over plain HTTP keeps the pages simple and lets the network tap
forward ordinary requests only.

### The drawer reads, never hooks
`ui/inspector.py` builds every step from objects the protocol already returns (sessions, prefixes,
headers), so the protocol code stayed unchanged. Signature checks are reported as passed because the
session could only start after `verify_bundle` checked both halves. Secrets appear only as SHA-256
fingerprints; a test scans every response for every private and derived key.

### Matching keys are shown with T and K_conf
The session key itself is not stored after the handshake, so cross-device matching uses T (public) and
the confirmation key's fingerprint, which both devices keep.

### Run Shor works on recordings, not on live chats
The oracle only knows keys created while it was recording, so Run Shor records its own conversation
(classical and PQ-Signal) rather than pretending to break the real devices' keys.

### The impersonation victim is simulated; the target is real
For the same reason, the live impersonation uses a simulated victim (Dave), whose keys the oracle
recorded, against a real device running the real protocol.

### A demo clock on each device
"Skip 24 h" moves one device's clock forward, to show the confirmation timeout without waiting a day.
It's clearly labelled as a demo control.

### The oracle is serialised with a lock
Two simultaneous attack runs in the console interfered, because the oracle replaces functions
process-wide. A lock now makes recordings take turns.

### Visual style
The layout and colours follow familiar messaging-app conventions (contact list, teal header, green
outgoing bubbles, a beige chat background). The app keeps its own name, PQ-Signal, and uses no other
product's logo or artwork. The safety-number QR code is drawn server-side by `segno`, so the pages need
no external scripts and work offline.
