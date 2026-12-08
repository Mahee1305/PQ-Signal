# PQ-Signal Study Guide

This guide teaches everything you need to understand, explain and change the PQ-Signal code. It assumes
you know basic programming, but nothing about cryptography, Signal or post-quantum algorithms.

Read it in order the first time. Every later section builds on the earlier ones.

| Part | What it teaches |
|---|---|
| 1 | The Python features the code uses |
| 2 | Cryptography from scratch |
| 3 | What quantum computers break, and what they don't |
| 4 | Post-quantum cryptography: LWE, ML-KEM, ML-DSA |
| 5 | Signal background: X3DH, PQXDH, the Double Ratchet, SPQR |
| 6 | Our design, end to end |
| 7 | Security analysis |
| 8 | Map of the codebase and a reading order |
| 9 | Viva question bank with model answers |
| 10 | The demo website |

A note on words. **Alice** always starts the conversation (the *initiator*). **Bob** is the person she
writes to (the *responder*). He may be offline when she starts. The **server** relays messages and stores
public keys. We never trust it. An **attacker** (or adversary) is anyone trying to read, change or forge
messages, and that includes a dishonest server.

---

# Part 1: Python concepts used in the code

## 1.1 `bytes` versus `str`

A `str` is text: a sequence of Unicode characters such as `"héllo"`. A `bytes` object is a sequence of
raw numbers from 0 to 255, such as `b"\x00\xff\x10"`. Cryptography works on bytes, never on text.

```python
key = b"\x01\x02\x03"        # bytes literal
len(key)                      # 3
key[0]                        # 1  (indexing a bytes object gives an int)
key + b"\x04"                 # concatenation: b"\x01\x02\x03\x04"
"hi".encode("utf-8")          # str -> bytes: b"hi"
b"hi".decode("utf-8")         # bytes -> str: "hi"
(5).to_bytes(4, "big")        # int -> 4 bytes, big-endian: b"\x00\x00\x00\x05"
int.from_bytes(b"\x00\x05", "big")   # bytes -> int: 5
bytes(32)                     # 32 zero bytes
```

**Big-endian** means the most significant byte comes first, like how we write decimal numbers. Our
encoding always uses big-endian so that every computer produces the same bytes.

**Why the project's rule is "secrets are always bytes":** if you convert a key to hex or base64 text, it's
easy to accidentally log it, compare it in the wrong format, or hash the text instead of the key. We only
convert to text at the edge, when saving to a JSON file or sending JSON over the network, and convert
straight back.

**base64** turns bytes into printable text (`b"\xff\x00"` becomes `"/wA="`). We use it only in JSON.

## 1.2 Type hints

Type hints tell readers and tools what kind of value a variable holds. Python doesn't enforce them while
running. The tool **mypy** checks them before the code runs.

```python
def add(a: int, b: int) -> int:
    return a + b

def find_key(key_id: int) -> bytes | None: ...   # returns bytes, or None
names: list[str] = []
table: dict[int, bytes] = {}
pair: tuple[bytes, bytes] = (b"a", b"b")
```

- `X | None` means "an X, or None". We use it for optional fields, such as "the one-time prekey, if
  there is one".
- `Final` from `typing` marks a constant that must never be reassigned. Every value in `constants.py`
  is `Final`.
- `mypy --strict` turns on every check. For example, it refuses functions without type hints and refuses
  silently mixing up types.

## 1.3 Dataclasses

A dataclass is a class that mainly holds data. Python writes the `__init__`, `__repr__` and `__eq__`
methods for you.

```python
from dataclasses import dataclass

@dataclass(frozen=True)
class X25519KeyPair:
    private_key: bytes
    public_key: bytes

pair = X25519KeyPair(private_key=b"...", public_key=b"...")
pair.public_key            # read a field
pair.public_key = b"x"     # ERROR: frozen=True makes it read-only
```

We use `frozen=True` for things that must never change after creation, such as public bundles and
parsed messages, which stops accidental modification. Ratchet state *does* change as messages flow, so
it is a normal (non-frozen) dataclass. `dataclasses.replace(obj, field=new)` makes a modified copy of a
frozen object, and `copy.deepcopy(obj)` makes a fully independent copy of a mutable one.

## 1.4 Exceptions

An exception signals that something went wrong. It stops normal execution until some code catches it.

```python
class PQSignalError(Exception):
    """Base class for every error our protocol raises."""

class SignatureError(PQSignalError):
    """A signature did not verify."""

def verify(...) -> None:
    if not ok:
        raise SignatureError("ML-DSA half of the prekey signature is invalid")

try:
    verify(...)
except SignatureError as error:
    print("refusing bundle:", error)
```

**Project rule:** never signal failure by returning `None` or `False`. A caller can forget to check a
return value, but an exception that nobody catches stops the program. In security code, the safe
behaviour on an unexpected problem is to **stop** ("fail closed"). All our exception types live in
`pqsignal/errors.py`, and they all inherit from `PQSignalError`, so a caller can catch "any protocol
error" in one place.

## 1.5 Modules and packages

A **module** is one `.py` file. A **package** is a folder of modules with an `__init__.py` file.

```
pqsignal/                 # package
    __init__.py
    constants.py          # module: pqsignal.constants
    primitives/           # sub-package
        __init__.py
        dh.py             # module: pqsignal.primitives.dh
```

```python
from pqsignal import constants
from pqsignal.primitives import dh
dh.generate_x25519_keypair()
```

We usually import the *module* and call `dh.generate_x25519_keypair()`, rather than importing the
function directly. One reason: the attack simulator temporarily replaces some primitive functions to
record keys (Part 6.12). It can only do that if the rest of the code looks the functions up through the
module each time.

`python -m simulator` runs the package's `__main__.py` file.

## 1.6 `async` / `await`

A server talks to many clients at once. Most of the time it is *waiting* for the network. With
**async** code, one thread switches between tasks whenever a task is waiting, instead of blocking.

```python
import asyncio

async def fetch() -> str:        # "async def" makes a coroutine function
    await asyncio.sleep(1)       # "await" pauses this task, letting others run
    return "done"

async def main() -> None:
    result = await fetch()
    print(result)

asyncio.run(main())              # start the event loop
```

- `async def` defines a coroutine. Calling it doesn't run it; you have to `await` it.
- `await` may only appear inside `async def`.
- `asyncio.gather(a(), b())` runs two coroutines concurrently.
- The **event loop** is the scheduler that decides which task runs next.

Our protocol code (handshake, ratchet) is ordinary synchronous code, because it's pure computation. Only
the server and the client's networking use async.

## 1.7 FastAPI and WebSockets

**HTTP** is request/response: the client asks, the server answers once. **FastAPI** is a framework that
turns decorated Python functions into HTTP endpoints:

```python
from fastapi import FastAPI
app = FastAPI()

@app.get("/prekeys/count")
def count_prekeys(user_id: str) -> dict[str, int]:
    return {"one_time": 42}
```

FastAPI reads the type hints to validate input. We describe request bodies with **pydantic** models,
which are classes whose fields are type-checked. A wrong type gives an automatic `422` error.

A **WebSocket** is a long-lived, two-way connection. After it opens, either side can send at any time.
That's exactly what a chat needs, because messages arrive whenever the other person sends them.

```python
@app.websocket("/ws")
async def relay(websocket: WebSocket) -> None:
    await websocket.accept()
    while True:
        data = await websocket.receive_text()
        ...
```

The server is run by **uvicorn**, an async web server program. In tests, FastAPI's `TestClient` lets us
call endpoints without starting a real server.

## 1.8 SQLite

SQLite is a full SQL database stored in one file, and Python includes it (`import sqlite3`). The server
keeps users, prekeys and queued messages in it.

```python
import sqlite3
db = sqlite3.connect("server.db")
db.execute("CREATE TABLE IF NOT EXISTS users (user_id TEXT PRIMARY KEY, token TEXT)")
db.execute("INSERT INTO users VALUES (?, ?)", ("alice", "t0k3n"))   # ? = safe parameter
row = db.execute("SELECT token FROM users WHERE user_id = ?", ("alice",)).fetchone()
db.commit()
```

- Always use `?` placeholders, never string formatting. Placeholders prevent **SQL injection**, where an
  attacker sends input that changes the meaning of a query.
- A **transaction** groups statements so they all happen or none do. `BEGIN IMMEDIATE` takes the write
  lock at the start, so two clients fetching Bob's bundle at the same moment can never receive the
  *same* one-time prekey.

## 1.9 pytest

pytest finds files named `test_*.py` and runs every function named `test_*` inside them.

```python
import pytest

def test_addition() -> None:
    assert 1 + 1 == 2                     # a failing assert fails the test

def test_bad_signature_raises() -> None:
    with pytest.raises(SignatureError):   # the test passes only if this raises
        verify(bad_signature)

@pytest.mark.parametrize("field", ["version", "counter", "tag"])
def test_tampering(field: str) -> None:   # runs once per value
    ...

@pytest.fixture
def alice() -> User:                      # reusable setup, injected by argument name
    return make_user("alice")

def test_something(alice: User) -> None:
    ...
```

**Test vectors** are published inputs with known correct outputs, for example from an RFC or from NIST.
If our wrapper gives the published output, we have strong evidence that we're calling the library
correctly.

## 1.10 Docker basics

Docker packages a program together with its whole environment (operating system libraries, Python,
compiled C libraries) into an **image**. A running image is a **container**. This matters for us because
liboqs is a C library that has to be compiled; Docker lets every teammate get the identical build.

- A **Dockerfile** is the recipe for building an image, step by step (`FROM python:3.14-slim-bookworm`,
  `RUN ...`, `COPY ...`).
- `docker build -t pqsignal .` builds an image.
- `docker run pqsignal pytest` runs a command in a new container.
- **docker compose** starts several containers together from `docker-compose.yml`, such as a server
  plus two clients.
- A **multi-stage build** compiles in one stage and copies only the results into a smaller final stage.

## 1.11 Code-quality tools

- **ruff** is a linter: it finds bugs and bad patterns (unused imports, shadowed names, and so on).
- **black** is a formatter: it rewrites code into one standard layout, so nobody argues about style.
- **mypy** is a type checker (see 1.2).

All three run in CI (continuous integration), which re-runs every check automatically on every change.

---

# Part 2: Cryptography from scratch

## 2.1 What we want from a secure messenger

| Goal | Plain meaning |
|---|---|
| **Confidentiality** | Only the intended person can read a message. |
| **Integrity** | Nobody can change a message without the change being detected. |
| **Authentication** | You know *who* sent a message. |
| **Forward secrecy (FS)** | If your keys are stolen *today*, messages from the *past* stay secret. |
| **Post-compromise security (PCS)** | If your keys are stolen today, *future* messages become secret again after a short "healing" exchange. |
| **Deniability** | A transcript of the chat doesn't prove to a third party (a "judge") that you took part. |

A **key** is a secret random byte string. Security is measured in **bits**: "128-bit security" means the
best attack takes about 2^128 operations. 2^128 is about 3.4 × 10^38. Even a billion computers, each doing
a billion operations per second, would need about 10^13 years.

## 2.2 Hash functions (SHA-512)

A hash function maps any input to a fixed-size "fingerprint". SHA-512 always outputs 64 bytes (512 bits).

```
SHA-512("abc")  = ddaf35a1 93617aba ... a54ca49f   (64 bytes)
SHA-512("abd")  = completely different 64 bytes
```

A good hash has three properties:

1. **Preimage resistance:** given an output `h`, you can't find any input `x` with `H(x) = h`.
2. **Second-preimage resistance:** given `x`, you can't find a *different* `x'` with `H(x') = H(x)`.
3. **Collision resistance:** you can't find *any* two different inputs with the same output.

For an n-bit hash, preimage attacks cost about 2^n and collision attacks about 2^(n/2) (the "birthday
paradox": in a room of only 23 people, two probably share a birthday).

**In our project:** SHA-512 computes the transcript hash T, the fingerprints, the prefix ID used to look
sessions up, and the replay-table entries.

## 2.3 HMAC: a keyed hash (message authentication code)

A **MAC** proves that a message came from someone holding a shared key, and wasn't changed. HMAC builds
a MAC from a hash function:

```
HMAC(K, m) = H( (K xor opad) || H( (K xor ipad) || m ) )
```

Here `||` means "concatenate", and `ipad` and `opad` are fixed constants. You don't need to remember the
formula. You do need to know:

- Without K, you can't compute a valid HMAC for any new message (it's **unforgeable**).
- HMAC output looks random to anyone without K, so it's also a **PRF** (pseudorandom function). That's why
  we can use it to derive keys.
- Compare MACs with `hmac.compare_digest`, never `==`. Normal `==` stops at the first different byte, so
  the time it takes leaks *where* the difference is. An attacker could use that to guess a valid tag byte
  by byte (a **timing attack**). `compare_digest` takes the same time no matter where the bytes differ.

**In our project:** HMAC-SHA-512 advances the ratchet's chain keys, and computes the confirmation tag that
proves Alice's identity to Bob.

## 2.4 HKDF: turning secrets into keys

A key-agreement step produces a "raw" shared secret, and it may not be uniformly random. (A Diffie-Hellman
output, for example, is a curve point, which has structure.) **HKDF** (RFC 5869) turns raw secrets into
proper keys in two steps:

```
Extract:  PRK = HMAC(salt, IKM)                        # squeeze randomness into one key
Expand:   T(1) = HMAC(PRK, info || 0x01)
          T(2) = HMAC(PRK, T(1) || info || 0x02)  ...  # stretch to the length you need
          output = first L bytes of T(1) || T(2) || ...
```

- **IKM** (input keying material) is the raw secret, or several secrets concatenated.
- **salt** is an optional extra value. A good salt can be a previous key.
- **info** is a context string. Different info gives completely unrelated outputs, which is how we get
  many independent keys from one secret without them interfering (see domain separation, 2.11).

**The key property for our project (the "combiner"):** if IKM = `secret1 || secret2 || secret3`, then
the output is secure **as long as at least one** of the secrets is unknown to the attacker. So we can put
classical *and* post-quantum secrets into one HKDF call. The attacker has to break *all* of them, which
is the heart of "hybrid" security. (Formally this relies on HKDF behaving as a *dual-PRF*. That's a
standard assumption, also used by Signal's PQXDH.)

## 2.5 Symmetric encryption, AEAD and AES-GCM

**Symmetric** encryption uses the same key to encrypt and decrypt. **AES** is the standard block cipher:
it scrambles 16-byte blocks under a 16-, 24- or 32-byte key. We use AES-256 (a 32-byte key).

**AEAD** (Authenticated Encryption with Associated Data) gives confidentiality *and* integrity in one
operation:

```
ciphertext_with_tag = Encrypt(key, nonce, plaintext, associated_data)
plaintext           = Decrypt(key, nonce, ciphertext_with_tag, associated_data)  # or ERROR
```

- **Associated data (AD)** is *authenticated but not encrypted*. We put the message header there, because
  the receiver needs to read it before decrypting, but it must not be changeable. If even one bit of the
  AD or the ciphertext changes, decryption fails.
- The **tag** (16 bytes for GCM) is the integrity check.

**AES-GCM** combines AES in *counter mode* (turning AES into a stream of random-looking bytes that is
XORed with the plaintext) with *GHASH* (a fast MAC). The nonce is 12 bytes.

**Nonces: the one rule you must never break.** A nonce ("number used once") must **never repeat with the
same key**. If it does:
1. XORing the two ciphertexts gives the XOR of the two plaintexts, which often reveals both.
2. The attacker can recover GHASH's internal authentication key and **forge** messages.

**How we obey the rule:** every message gets its own *fresh key* from the ratchet (Part 5), and that key
is used exactly once. Since the key is never reused, we can safely derive the nonce deterministically from
the same message key. A test checks that no message key is ever used twice.

**Key commitment (advanced):** AES-GCM is not *key-committing*: someone who chooses keys can build one
ciphertext that decrypts correctly under two different keys. It doesn't matter for us, because an
attacker never gets to choose our message keys. It's still good to know if asked.

## 2.6 Diffie-Hellman key exchange, with numbers

Diffie-Hellman (DH) lets two people agree on a shared secret over a public channel, without ever sending
the secret itself.

**Public setup:** a prime `p = 23` and a generator `g = 5`.

| Step | Alice | Bob |
|---|---|---|
| Choose a private number | a = 6 | b = 15 |
| Compute the public value | A = 5^6 mod 23 = **8** | B = 5^15 mod 23 = **19** |
| Exchange public values | sends 8 | sends 19 |
| Compute the shared secret | 19^6 mod 23 = **2** | 8^15 mod 23 = **2** |

Both get 2, because `(g^b)^a = g^(ab) = (g^a)^b`. Let's check Alice's side by repeated squaring:
19^2 = 361 = 15·23 + 16, so 16. Then 19^4 = 16^2 = 256 = 11·23 + 3, so 3. Then 19^6 = 3 × 16 = 48 =
2·23 + 2, so **2**.

An eavesdropper sees `p, g, A = 8, B = 19`. To get the secret, they need `a` from `5^a mod 23 = 8`. This
is the **discrete logarithm problem**. With 23 it's trivial, but with large enough numbers, no classical
computer can do it in any reasonable time. (A quantum computer can: see Part 3.)

**Important: DH alone is not authenticated.** A "man in the middle" can do one DH with Alice and another
with Bob, and relay everything. Authentication has to come from somewhere else, such as long-term keys
that the other person already knows.

## 2.7 Elliptic curves and X25519

Elliptic-curve DH (ECDH) does the same thing in a different group, and gets the same security with much
smaller keys (32 bytes instead of hundreds).

An **elliptic curve** is the set of points `(x, y)` satisfying an equation like `y^2 = x^3 + ax + b`,
with all arithmetic done mod a prime. There is a rule for "adding" two points to get a third point
(geometrically: draw a line through them, find where it hits the curve again, and reflect). Adding a
point `G` to itself `k` times gives `k·G`, a **scalar multiplication**.

**A tiny worked example.** Take the curve `y^2 = x^3 + 2x + 2 (mod 17)` and the point `G = (5, 1)`.

- Doubling: `λ = (3x^2 + a) / (2y) = (3·25 + 2) / 2 = 77/2 ≡ 9 · 9 ≡ 13 (mod 17)`. (Dividing by 2 mod 17
  means multiplying by 9, because 2·9 = 18 ≡ 1.) Then `x = λ^2 − 2·5 = 159 ≡ 6` and
  `y = λ(5 − 6) − 1 = −14 ≡ 3`. So **2G = (6, 3)**.
- Adding: `3G = G + 2G` gives `λ = (3 − 1)/(6 − 5) = 2`, `x = 4 − 5 − 6 ≡ 10`, `y = 2(5 − 10) − 1 ≡ 6`. So
  **3G = (10, 6)**.

ECDH: Alice picks `a = 2` and publishes `A = 2G = (6, 3)`. Bob picks `b = 3` and publishes
`B = 3G = (10, 6)`. Both compute `6G` (Alice as `2·B`, Bob as `3·A`), which works out to **(16, 13)**.
Finding `a` from `A = a·G` is the **elliptic-curve discrete logarithm problem (ECDLP)**.

**X25519** is ECDH on Curve25519 (RFC 7748), with these practical features:
- Private key: 32 random bytes, "clamped" (a few bits fixed) for safety.
- Public key and shared secret: 32 bytes each. Only the x-coordinate is used.
- Security: about 128 bits against classical computers. **Zero** against a large quantum computer.
- **Low-order points.** A malicious public key can be a point of tiny order, which makes the shared
  secret all zeros no matter what your private key is. Our wrapper rejects an all-zero result, so an
  attacker can't force a known secret on us.

## 2.8 Digital signatures and Ed25519

A signature scheme has three functions:
- `KeyGen()` gives (signing key `sk`, verification key `pk`)
- `Sign(sk, m)` gives `σ`
- `Verify(pk, m, σ)` gives accept or reject

Anyone with `pk` can verify, but only the holder of `sk` can sign. Unlike a MAC, a signature is
**publicly verifiable**. That makes it non-deniable: a signature on a message proves to *anyone* that the
key holder signed it. This is why our protocol never signs conversation messages (see deniability, 7.5).

**Ed25519** (RFC 8032) is a signature scheme on an elliptic curve related to Curve25519:
- Public key 32 bytes, signature 64 bytes.
- Deterministic: the per-signature random number comes from hashing the key and the message, so a bad
  random number generator can't leak the key. (This failure is famous: it once exposed the PlayStation 3
  signing key.)
- Rough idea: `R = r·B`, `S = r + H(R || A || M)·a (mod L)`. The verifier checks `S·B = R + H(R||A||M)·A`.
- Broken by quantum computers, for the same reason as ECDH (ECDLP).

**Signal's XEdDSA trick:** Signal uses *one* X25519 key both for DH and for signing (by converting it).
We use **separate** keys: an X25519 key for DH and an Ed25519 key for signing. This is simpler and avoids
using one key for two different jobs.

## 2.9 KEMs: key encapsulation mechanisms

A **KEM** is the post-quantum world's replacement for DH. It has three functions:

```
(ek, dk)    = KeyGen()          # encapsulation key (public), decapsulation key (private)
(ct, ss)    = Encaps(ek)        # anyone with ek: random shared secret ss, plus ciphertext ct
ss          = Decaps(dk, ct)    # only the holder of dk recovers ss
```

DH is symmetric: both sides contribute and compute. A KEM is **asymmetric**: the *encapsulator* picks the
secret and "posts" it, and only the decapsulator can open it. Part 4.3 explains why this changes the
protocol design.

## 2.10 Canonical encoding

Before we hash or sign a structure made of several byte strings, we need *one exact way* to turn it into
bytes. Just concatenating is **ambiguous**:

```
fields ["ab", "c"]  ->  "abc"
fields ["a", "bc"]  ->  "abc"      # same bytes, different meaning!
```

If two different meanings give the same bytes, a signature or hash on one also "covers" the other, and an
attacker may be able to swap one for the other. Our rule, in `encoding.py`, is to write each field as a
**4-byte big-endian length followed by the bytes**:

```
["ab", "c"]  ->  00000002 6162 00000001 63
["a", "bc"]  ->  00000001 61   00000002 6263      # now different
```

A missing optional field (for example, no one-time prekey) is encoded as length 0, so "absent" can never
be confused with "present". The decoder is strict: it rejects truncated data, extra trailing bytes, and
the wrong number of fields.

## 2.11 Domain separation

**Domain separation** means giving every *use* of a key or function its own unique label, so that an
output produced for one purpose can never be mistaken for, or replayed as, an output for another. For
example:

```
HKDF(..., info = "PQSignal-v1 handshake"  || T)       # the session key
HKDF(..., info = "PQSignal-v1 root"       || ...)     # a ratchet root step
HMAC(K,   "PQSignal-v1 confirm" || ...)               # the confirmation tag
Sign(sk,  "PQSignal-v1 prekey signature" || ...)      # prekey signatures
```

Without labels, a value signed in one context might verify in another (a **cross-protocol attack**), or
two derivations might accidentally produce the same key. Every label is a constant in `constants.py`,
every label starts with `PQSignal-v1`, and a test checks that no two labels are equal.

---

# Part 3: Quantum threats

## 3.1 What a quantum computer is (just enough)

A classical bit is 0 or 1. A quantum bit (**qubit**) can be in a *superposition* of both. Quantum
algorithms use interference between possibilities to make wrong answers cancel out and right answers
reinforce. This does **not** mean "trying every answer at once and reading off the right one". Only
problems with special structure get large speedups.

No quantum computer today can break real cryptography. The concern is the future: a
**cryptographically relevant quantum computer (CRQC)**.

## 3.2 Shor's algorithm: breaks public-key crypto completely

Shor's algorithm finds the *period* of a function efficiently. Both factoring and discrete logarithms
can be turned into period finding. So a large quantum computer can:

| Broken by Shor | Why it matters to us |
|---|---|
| RSA | (not used) |
| Diffie-Hellman mod p | (not used) |
| **ECDH / X25519** | Recovers private keys from public keys, so the attacker can compute every DH value |
| **Ed25519 / ECDSA** | Recovers the signing key, so the attacker can forge signatures |

Shor runs in polynomial time. It isn't a "slightly faster attack"; these schemes are **completely
broken**. Making keys bigger doesn't help.

## 3.3 Grover's algorithm: weakens symmetric crypto a little

Grover's algorithm searches N possibilities in about √N steps instead of N.

| Primitive | Classical security | Against Grover | Fine? |
|---|---|---|---|
| AES-128 | 128 bits | about 64 bits | weak |
| **AES-256** | 256 bits | about 128 bits | **yes** |
| SHA-256 preimage | 256 bits | about 128 bits | yes |
| **SHA-512 preimage** | 512 bits | about 256 bits | **yes** |

Grover is also very hard to parallelise and needs extremely long quantum computations, so these numbers
are pessimistic for the attacker. The standard answer is simply to **double symmetric key sizes**, which
is why we use AES-256, SHA-512 and HMAC-SHA-512.

**A subtle place Grover matters: safety numbers.** If a fingerprint shown to users is shortened to, say,
about 100 bits, then finding a *different* key with the same short fingerprint (a second preimage) costs
about 2^100 classically, but only about 2^50 with Grover. That's why our QR code carries the **full**
512-bit fingerprints, and the short number on screen is described honestly as a convenience.

## 3.4 What quantum computers do *not* break

- Symmetric ciphers and hashes, with doubled sizes (as above).
- **Lattice problems** such as LWE (Part 4). No efficient quantum algorithm for them is known, despite
  decades of research. ML-KEM and ML-DSA are built on them.

## 3.5 Harvest now, decrypt later (HNDL)

An attacker can **record encrypted traffic today**, store it, and decrypt it years later when a quantum
computer exists. So **confidentiality** must be post-quantum *now*, even before quantum computers exist.

**Authentication** is different. Forging a signature only helps an attacker *during* a live
conversation. Recording traffic today doesn't let anyone impersonate you in the past. That's why Signal
made confidentiality post-quantum first (PQXDH, 2023) and left authentication classical. Our project goes
further and makes authentication post-quantum as well.

## 3.6 Why hybrid?

The post-quantum algorithms are new. Lattice schemes have been studied for decades, but *these specific
designs* are young, and implementation bugs or new attacks are possible. (One finalist in the NIST
competition, SIKE, was broken in 2022 on a laptop.) So we combine both:

- **Hybrid secrets:** HKDF over classical *and* PQ secrets (2.4). To win, the attacker must break both.
- **Hybrid signatures:** an Ed25519 signature *and* an ML-DSA signature, and **both** must verify.

**Result:** the system is never weaker than classical Signal today, and stays secure even if a quantum
computer appears, as long as at least one family of assumptions survives.

---

# Part 4: Post-quantum cryptography

## 4.1 Learning With Errors (LWE), with a small example

**Without errors, it's easy.** If I give you `A·s = b` with a known matrix A and vector b, Gaussian
elimination finds the secret vector s.

**With small errors, it's hard.** If I give you `b = A·s + e (mod q)`, where `e` is a vector of *small*
random noise, no efficient algorithm (classical or quantum) is known for finding `s` when the dimensions
are large. That's the **LWE problem**.

**Toy example** with q = 17 and secret s = (2, 3):

| Sample | a | e (small) | b = a·s + e mod 17 |
|---|---|---|---|
| 1 | (5, 8) | +1 | 10 + 24 + 1 = 35 ≡ **1** |
| 2 | (3, 11) | −1 | 6 + 33 − 1 = 38 ≡ **4** |
| 3 | (14, 2) | 0 | 28 + 6 = 34 ≡ **0** |
| 4 | (7, 7) | +1 | 14 + 21 + 1 = 36 ≡ **2** |

The public key is the list of (a, b) pairs. The private key is s.

**Encrypting one bit μ (Regev's scheme):** pick a random subset of the samples, say {1, 3}, and add them:
- `u = a1 + a3 = (19, 10) ≡ (2, 10)`
- `v = b1 + b3 + μ·⌊q/2⌋ = 1 + 0 + μ·8`. For μ = 1, v = **9**.

The ciphertext is (u, v).

**Decrypting with s:** compute `v − u·s = 9 − (2·2 + 10·3) = 9 − 34 = −25 ≡ 9 (mod 17)`. The leftover is
`μ·8 + (e1 + e3) = 8 + 1 = 9`. 9 is closer to 8 (which is q/2) than to 0, so **μ = 1**. If μ had been 0,
the leftover would be 1, which is close to 0. The noise is small enough not to flip the bit.

**Without s**, `v` looks random, because of the noise.

## 4.2 Module-LWE

Plain LWE needs huge matrices (big keys). **Module-LWE** replaces numbers with *polynomials* in the ring
`R_q = Z_q[X] / (X^256 + 1)`. Each element is a polynomial with 256 coefficients, each mod q. A k×k
matrix of these polynomials then plays the role of A. The structure keeps keys smaller and makes
multiplication fast (using the NTT, a cousin of the FFT). The **rank k** controls security: larger k means
more security and bigger keys.

## 4.3 ML-KEM (FIPS 203)

ML-KEM (formerly CRYSTALS-Kyber) is a KEM built on Module-LWE, with q = 3329 and n = 256.

| Parameter set | k | NIST category | ek (bytes) | ct (bytes) | ss |
|---|---|---|---|---|---|
| ML-KEM-512 | 2 | 1 (≈AES-128) | 800 | 768 | 32 |
| **ML-KEM-768** | 3 | 3 (≈AES-192) | 1184 | 1088 | 32 |
| **ML-KEM-1024** | 4 | 5 (≈AES-256) | 1568 | 1568 | 32 |

We use ML-KEM-1024 in the handshake (as Signal's PQXDH does) and ML-KEM-768 in the ratchet (as Signal's
SPQR does), because ratchet keys travel in every message header and smaller is worth it there.

**Where the sizes come from:** the encapsulation key is k polynomials × 256 coefficients × 12 bits, plus a
32-byte seed. For k = 3: 3 × 384 + 32 = 1184. The ciphertext is compressed to 10 or 11 bits per
coefficient (for u) and 4 or 5 bits (for v). For ML-KEM-768: 32 × (10·3 + 4) = 1088.

**KEM versus DH: the difference that shapes our protocol.** With DH, *both* parties' private keys are
needed to compute the secret, so the secret authenticates both sides (if both keys are long-term). With a
KEM, the **encapsulator chooses** `ss`. So:
- Encapsulating to Bob's long-term key authenticates **Bob** to the encapsulator (only Bob can open it).
- It tells Bob **nothing** about who encapsulated, because anyone can encapsulate to a public key.

So Alice can't authenticate *herself* with a KEM in her first message. Someone has to encapsulate *to*
her, and Bob can only do that after he hears from her. That costs one round trip. This is the central
design fact of our project.

**The Fujisaki–Okamoto (FO) transform: from "secure against eavesdroppers" to "secure against active
attackers".** The inner encryption scheme (K-PKE, like Regev above) is only secure against passive
attackers (**IND-CPA**). An active attacker who sends modified ciphertexts and watches how decryption
reacts could learn the secret key. ML-KEM wraps K-PKE with the FO transform:

```
Encaps(ek):
    m  = 32 random bytes
    (K, r) = G(m || H(ek))          # derive the key AND the encryption randomness from m
    c  = K-PKE.Encrypt(ek, m, r)    # deterministic, given r
    return (c, K)

Decaps(dk, c):
    m' = K-PKE.Decrypt(dk, c)
    (K', r') = G(m' || H(ek))
    c' = K-PKE.Encrypt(ek, m', r')  # RE-ENCRYPT and compare
    if c' == c:  return K'
    else:        return J(z || c)   # "implicit rejection": a pseudorandom key from a secret z
```

- **Re-encryption check:** decapsulation re-runs encryption and checks that it gets the *same*
  ciphertext. A tampered ciphertext won't match.
- **Implicit rejection:** on a mismatch, ML-KEM doesn't raise an error. It returns a *random-looking key*
  derived from a secret value z. The caller can't tell "invalid ciphertext" from "valid ciphertext, other
  key", so an attacker gets no yes/no oracle. In our protocol, a tampered ciphertext simply gives a wrong
  key, and the following AEAD decryption fails.

This makes ML-KEM **IND-CCA2** secure (secure even against attackers who can ask for decryptions of other
ciphertexts). We rely on this because our client automatically sends a confirmation after decapsulating,
which an attacker could try to use as a reaction oracle.

**Binding: why we hash ciphertexts and keys into our transcript.** Does the shared secret K "bind" (pin
down) the ciphertext and the public key used? In ML-KEM, K comes from `m` and `H(ek)`, but not from the
ciphertext itself. Research in 2024 (Cremers, Dax and Medinger, "Keeping Up with the KEMs"; Schmieg,
"Unbindable Kemmy Schmidt") showed that ML-KEM's K binds ek and ct when keys are generated honestly, but
**not** when an attacker crafts a malicious decapsulation key. A separate formal analysis of Signal's
PQXDH (Bhargavan, Jacomme, Kiefer and Schmidt, USENIX Security 2024) found related problems in an early
PQXDH version, and Signal updated the specification. **Our response:** we don't rely on the KEM for
binding. Every ciphertext and every public key goes into the transcript hash T, and into the HKDF info of
the step that uses them. That way the derived key depends on the exact ct and ek, whatever the KEM
guarantees.

**Encapsulation-key validation:** FIPS 203 requires checking that an encapsulation key decodes properly
(every coefficient below q). Our wrapper checks this before using any key received from someone else.

## 4.4 ML-DSA (FIPS 204), at a high level

ML-DSA (formerly CRYSTALS-Dilithium) is a lattice signature scheme. The idea is **Fiat–Shamir with
aborts**:
1. The signer picks a random masking vector y and commits to `w = A·y` (rounded).
2. The challenge c is a hash of the commitment and the message.
3. The response is `z = y + c·s`, where s is the secret.
4. If z would leak information about s (if it's too large), the signer **aborts and retries** with a new
   y. This "rejection sampling" makes the published z independent of s.
5. The verifier checks that `A·z − c·t ≈ w` and that z is small.

| Parameter set | NIST category | pk (bytes) | signature (bytes) |
|---|---|---|---|
| ML-DSA-44 | 2 | 1312 | 2420 |
| ML-DSA-65 | 3 | 1952 | 3309 |
| **ML-DSA-87** | 5 | 2592 | **4627** |

We use ML-DSA-87 (category 5) so the signatures match ML-KEM-1024's security level. ML-DSA signatures
here are only used on **prekeys**, never on messages, so deniability isn't affected.

## 4.5 Why post-quantum objects are so large

Lattice security comes from high dimension: hundreds of coefficients per polynomial, several polynomials
per vector. An X25519 key is 32 bytes. An ML-KEM-1024 key is 1568, about **50 times larger**. An Ed25519
signature is 64 bytes. An ML-DSA-87 signature is 4627, about **72 times larger**. That's the main cost of
post-quantum security, and why Bob's prekey bundle is about 15 KB (Part 6.3).

---

# Part 5: Signal background

## 5.1 The asynchronous problem and prekeys

When Alice wants to message Bob, Bob is usually **offline**. A normal key exchange needs both parties
online, so Signal's solution is **prekeys**: Bob uploads public keys to the server *in advance*. Alice
downloads a **prekey bundle** and can then compute a shared secret on her own.

- **Identity key (IK):** Bob's long-term key. It defines "who Bob is".
- **Signed prekey (SPK):** a medium-term key, signed with the identity key and replaced about weekly.
- **One-time prekeys (OPK):** a batch of keys, each handed out **once** and deleted after use. They give
  the first message better forward secrecy.
- **Last-resort prekey:** if one-time prekeys run out, a reusable key is used instead (weaker; see 7.6).

## 5.2 X3DH, term by term

Alice has her identity key IK_A and generates a fresh **ephemeral key** EK_A. Bob's bundle gives IK_B,
SPK_B and (if available) OPK_B. Alice computes:

| Term | Keys | What it gives |
|---|---|---|
| DH1 = DH(IK_A, SPK_B) | Alice's long-term key, Bob's signed prekey | **Authenticates Alice**: only Alice knows IK_A's private key |
| DH2 = DH(EK_A, IK_B) | Alice's ephemeral key, Bob's long-term key | **Authenticates Bob**: only Bob can compute this |
| DH3 = DH(EK_A, SPK_B) | ephemeral, signed prekey | **Forward secrecy**: neither long-term key is involved |
| DH4 = DH(EK_A, OPK_B) | ephemeral, one-time prekey | **Extra forward secrecy and replay protection**: OPK_B is deleted after use |

```
SK = HKDF( F || DH1 || DH2 || DH3 || DH4 )      F = 32 bytes of 0xFF
```

**Why F?** In Signal, the same identity key is used for X25519 and XEdDSA signatures. The 32 0xFF bytes
make the KDF input start with something that can never be a valid curve encoding, which keeps the KDF
domain separate from the signature domain. We keep F to stay faithful to the PQXDH specification and its
analysis, although our separate Ed25519 key means its original reason doesn't strictly apply. (Expect
this question in the viva.)

**Why DH1 *and* DH2?** Each authenticates one party. DH(IK_A, IK_B) alone would give the same key in
every session between the two, with no freshness and no forward secrecy.

**Known weaknesses of X3DH:**
- **Key-compromise impersonation (KCI):** if Bob's SPK private key is stolen, the thief can compute
  DH1 = DH(SPK_B, IK_A) using only Alice's *public* key, and so impersonate *anyone* to Bob.
- **Replay without an OPK:** if no one-time prekey was used, an attacker can resend Alice's first message
  later, and Bob will accept it again.
- **Everything breaks with Shor:** the attacker recovers every private key from public values.

## 5.3 PQXDH (Signal, 2023)

PQXDH adds **one** ML-KEM encapsulation to X3DH. Bob also publishes signed ML-KEM-1024 prekeys (one-time
ones, plus a last-resort one). Alice computes `(CT, SS) = Encaps(PQPK_B)`, sends CT, and:

```
SK = HKDF( F || DH1 || DH2 || DH3 || DH4 || SS )
```

**What it achieves:** a quantum attacker who recorded the handshake can't compute SS, so can't compute
SK. Harvest-now-decrypt-later is defeated.

**What it doesn't achieve:** authentication is still DH1 and DH2 plus Ed25519/XEdDSA signatures, all
classical. An *active* quantum attacker can impersonate either party. That's the gap our project closes.

## 5.4 The Double Ratchet

After the handshake, the **Double Ratchet** encrypts each message with a **new key**, using two
interlocking ratchets.

### The symmetric ratchet (KDF chains) gives forward secrecy

A **chain key** CK is advanced once per message:

```
MK  = HMAC(CK, 0x01)      # message key: used once, then deleted
CK' = HMAC(CK, 0x02)      # next chain key: the old CK is deleted
```

HMAC is one-way: from CK' you can't go back to CK or to old message keys. So if a phone is stolen today,
the thief can't decrypt messages that were already received and deleted. That's **forward secrecy**.

### The DH ratchet gives post-compromise security

Each party has a **ratchet key pair**. Every time the direction of conversation changes (Alice sends,
then Bob replies), the sender generates a **new** ratchet key and mixes a fresh DH into the **root key**:

```
RK', CK = HKDF( salt = RK, ikm = DH(my_new_ratchet_key, their_ratchet_key) )
```

If an attacker steals the whole state but then only *watches*, the next DH ratchet step introduces a
secret the attacker doesn't know (the new private key), and the attacker is locked out again. That's
**post-compromise security** (the session "heals"). It only works if the attacker stays **passive** during
the healing step. An attacker who actively changes messages can keep themselves in the conversation.

### How the steps are arranged

Each message carries a header with the sender's current ratchet public key, `PN` (how many messages were
in the sender's *previous* chain) and `N` (this message's number in the current chain). When a header
arrives with a **new** ratchet key, the receiver does a *receiving step* (derive the new receiving chain)
and immediately a *sending step* (make its own new ratchet key and a new sending chain for its reply).

### Out-of-order and lost messages

Networks reorder and drop messages. If message 5 arrives before 3 and 4, the receiver advances the chain
to 5 and **stores** the message keys for 3 and 4 as "skipped keys". `PN` tells the receiver how many
messages of the previous chain it might still be missing. The number of stored keys is limited
(`MAX_SKIP`), otherwise an attacker could send "message number 1,000,000,000" and make the receiver
compute a billion keys (a denial-of-service attack).

**Trial decryption on a copy:** the receiver must not change its real state until AEAD decryption has
succeeded. Otherwise a single garbage message could break the session. So decryption works on a copy of
the state, and the copy replaces the real state only on success.

### Why a quantum attacker breaks the classical Double Ratchet's PCS

With Shor, an attacker who sees the new ratchet public key in a header simply computes its private key.
The "fresh secret" isn't secret any more, so classical PCS gives **nothing** against a quantum attacker.
That's why the ratchet needs a KEM too.

## 5.5 SPQR and the Triple Ratchet (Signal, 2025), and why we didn't build them

Signal's **SPQR** (Sparse Post-Quantum Ratchet) adds post-quantum healing with ML-KEM-768. Because ML-KEM
keys and ciphertexts are over 1 KB, SPQR splits them into **erasure-coded chunks** spread across many
messages, so each message stays small and lost messages don't matter. It runs as a **separate ratchet**
next to the unchanged Double Ratchet. The **Triple Ratchet** combines the two: each message key is
derived from *both* the Double Ratchet key and the SPQR key.

**Why we didn't build it:**
- It needs a second state machine (epochs, chunk assembly, erasure codes) and a second skipped-key store.
  That's a lot to implement correctly and explain line by line.
- Our design puts an ML-KEM encapsulation directly into each DH ratchet step (Part 6.6). It's one state
  machine, it heals after **every round trip**, and it's much simpler to analyse.
- **Our cost:** about 2.3 KB extra per message header. Signal's chunking avoids that. In a report we say
  plainly: "We chose simplicity over bandwidth; SPQR is the bandwidth optimisation."

---

# Part 6: Our design, end to end

## 6.1 The idea in one paragraph

We start from Signal's PQXDH and the Double Ratchet, and add three things:
1. **CT2:** Alice also encapsulates to Bob's long-term ML-KEM identity key. Only the real Bob can open it,
   so **Bob is post-quantum authenticated from the first message**.
2. **CT3 and confirmation:** Bob's first reply encapsulates to *Alice's* long-term ML-KEM identity key, and
   that secret goes into Bob's very first sending chain. Alice proves she could open it by sending a
   **confirmation tag**. So **Alice is post-quantum authenticated after one round trip**, and her earlier
   messages are then verified retroactively.
3. **ML-KEM in every ratchet step:** each DH ratchet step also carries an ML-KEM-768 encapsulation, so
   the session **heals against quantum attackers**.

No signature ever covers conversation data, so the protocol stays **deniable**.

## 6.2 Keys

**Each user's long-term identity:**

| Name | Algorithm | Used for |
|---|---|---|
| IK | X25519 | DH1 (as Alice) and DH2 (as Bob): classical authentication |
| IKS | Ed25519 **and** ML-DSA-87 (a "hybrid" key: two key pairs) | Signing prekeys, and nothing else |
| IKK | ML-KEM-1024 | CT2 (when you are Bob) and CT3 (when you are Alice): post-quantum authentication |

**Bob's prekeys on the server:**

| Name | Algorithm | Signed? | Lifetime |
|---|---|---|---|
| SPK | X25519 | yes (hybrid) | replaced every rotation period; the previous one is kept for a grace period |
| OPK | X25519 | **no** | used once, then deleted |
| PQSPK | ML-KEM-1024 | yes (hybrid) | last resort; rotated like the SPK |
| PQOPK | ML-KEM-1024 | yes (hybrid) | used once, then deleted |

**Why OPKs aren't signed:** if the server swaps an OPK for a fake one, the worst case is the same as
"there was no OPK", which X3DH already allows. Signing 100 OPKs with 4.6 KB ML-DSA signatures would cost
about 470 KB for no security gain. (Signal also leaves OPKs unsigned.)

**Why the PQ prekeys *are* signed with ML-DSA:** without a post-quantum signature, an active quantum
attacker could forge the Ed25519 signature and swap in their own PQ prekey. They'd learn SS1 now, and if
they stole Bob's IKK later they'd also have SS2, so post-quantum forward secrecy would be lost.

**Why separate X25519 and Ed25519 keys** (instead of Signal's XEdDSA): one key, one job. It's easier to
reason about, and there's no cross-use between DH and signatures.

## 6.3 The hybrid prekey signature

The bytes being signed are:

```
M = encode( "PQSignal-v1 prekey signature", IKS_ed25519_public, IKS_mldsa_public,
            key_type, key_id, prekey_public )
signature = ( Ed25519.Sign(M), ML-DSA-87.Sign(M) )
```

**Both** halves must verify. Each detail has a reason:
- **"Both" (an AND-combiner):** forging requires breaking Ed25519 *and* ML-DSA. A quantum attacker breaks
  Ed25519 but not ML-DSA, and a hypothetical ML-DSA break doesn't touch Ed25519.
- **Both public keys inside M:** the two halves are tied together, so a half can't be cut out and reused
  with a different partner key.
- **key_type inside M:** a signature on an X25519 prekey can never be reused as a signature on an ML-KEM
  prekey that happens to have the same ID (key confusion).
- **The label:** domain separation (2.11).

**Bundle size** (raw key and signature bytes, with one PQ prekey):
32 (IK) + 2624 (IKS) + 1568 (IKK) + 4723 (SPK + signature) + 32 (OPK) + 6259 (PQ prekey + signature) =
**15,238 bytes**. The encoding adds a little for IDs and length prefixes. The benchmarks print the exact
encoded size.

## 6.4 Fingerprints and safety numbers

```
fingerprint(user) = SHA-512( encode("PQSignal-v1 fingerprint", user_id, IK, IKS_ed, IKS_mldsa, IKK) )
```

The fingerprint covers **all** identity keys, including IKK. If the server swapped Bob's IKK for its own,
the fingerprint would change.

- **QR payload:** both full 64-byte fingerprints, ordered by user ID. Comparing these is post-quantum
  secure (about 256-bit second-preimage security against Grover).
- **On-screen safety number:** 60 digits (30 per user, from the first 30 bytes of each fingerprint, 5 bytes
  becoming 5 digits at a time). It's convenient for reading aloud, with classical-level security only.

**What authentication really rests on:** "Bob is authenticated" means "only the holder of the IKK_B
private key can read this". That's meaningful only if Alice has the *real* IKK_B. She gets it from the
server, which is trust on first use (TOFU). A user who compares safety numbers in person removes the need
to trust the server. If Bob's identity keys ever change, the client warns: "safety number changed".

## 6.5 The handshake

### Alice starts a session

1. **Fetch the bundle.** The server removes one OPK and one PQOPK from its store as it hands them out. If
   no PQOPKs are left, the bundle contains the PQSPK instead.
2. **Verify the signatures.** Both hybrid signatures (on the SPK and on the PQ prekey) must fully verify.
   If the bundle has **no PQ prekey at all**, Alice refuses (`DowngradeError`). There is never a fallback
   to classical X3DH, and that refusal is our downgrade protection.
3. **Check identity continuity.** If Bob's identity keys differ from the ones saved last time, warn.
4. **Generate an ephemeral X25519 key EK_A**, and compute:
   ```
   DH1 = DH(IK_A, SPK_B)      DH2 = DH(EK_A, IK_B)
   DH3 = DH(EK_A, SPK_B)      DH4 = DH(EK_A, OPK_B)        (only if an OPK was provided)
   (CT1, SS1) = ML-KEM-1024.Encaps(PQ prekey of Bob)       secrecy against quantum attackers
   (CT2, SS2) = ML-KEM-1024.Encaps(IKK_B)                  post-quantum authentication of Bob
   ```
5. **Compute the transcript hash:**
   ```
   T = SHA-512( encode( "PQSignal-v1 transcript", version, "initiator",
                        Alice: user_id, IK, IKS_ed, IKS_mldsa, IKK,
                        Bob:   user_id, IK, IKS_ed, IKS_mldsa, IKK,
                        SPK_B, SPK id, OPK_B or empty, OPK id or empty,
                        PQ prekey kind, PQ prekey public key, PQ prekey id,
                        EK_A, CT1, CT2 ) )
   ```
6. **Derive the session key:**
   ```
   SK = HKDF( salt = 64 zero bytes,
              ikm  = F || DH1 || DH2 || DH3 || [DH4] || SS1 || SS2,
              info = "PQSignal-v1 handshake" || T,
              length = 32 )
   ```
7. **Delete** EK_A's private key, the DH outputs, SS1 and SS2.
8. **Start the ratchet** (6.6) and encrypt the first message.
9. **Send the initial message:** a *prefix* (Alice's identity public keys, EK_A, the prekey IDs, the PQ
   prekey kind, CT1, CT2) plus a normal ratchet message. Until Bob replies, *every* message Alice sends
   carries the same prefix, because Bob might miss the first one.

### Why each part of T is there

| Item in T | Attack it stops |
|---|---|
| version | Downgrade: a message built under another version gives a different T, so a different key |
| "initiator" | Role confusion: Alice's view and Bob's view can't be swapped |
| both full identity tuples (including IKS, which isn't used in key agreement) | Unknown-key-share and identity mix-ups: the session is bound to exactly these two identities, as shown by their safety numbers |
| the prekeys and their IDs | Key substitution: the key depends on exactly which prekeys were used |
| empty-or-present OPK fields | Ambiguity between "no OPK" and "an OPK" (canonical encoding) |
| CT1, CT2 and the PQ public key | ML-KEM's weak binding (4.3): the key now depends on the exact ciphertexts and keys |

T goes into the HKDF `info`, so a different T gives a different SK. T is also the **session ID**, and it's
part of every message's AEAD associated data.

### Bob receives the initial message

1. **Is this a repeat?** Compute `prefix_id = SHA-512(prefix bytes)` and look for an existing session with
   that ID. If one exists, this is Alice repeating her prefix, so skip the handshake entirely and just
   decrypt with the ratchet. (Bob can't compute T first: he deleted the one-time prekey private keys
   after the first message, and T needs their public keys.)
2. Check the version. Look up SPK, OPK and the PQ prekey **by ID in Bob's own store**. If any ID is
   unknown or already used, reject.
3. If the PQ prekey is the last-resort PQSPK, check the **replay table** for that PQSPK: if
   `SHA-256(EK_A || CT1)` is already there, reject (`ReplayError`).
4. Compute the same DH values from his side, `SS1 = Decaps(PQ prekey, CT1)` and `SS2 = Decaps(IKK_B, CT2)`.
   Rebuild T **from his own stored public keys**, never from keys Alice claims. Derive SK.
5. Start his ratchet and **try to decrypt**. Only if decryption succeeds:
   - delete the used OPK and PQOPK private keys (or record the replay-table entry for a PQSPK);
   - store the new session as **UNCONFIRMED**;
   - perform his first ratchet step and send an **automatic reply** carrying CT3 (6.7).

**Why delete prekeys only after successful decryption?** Otherwise anyone could send garbage that names
Bob's one-time prekey IDs and "burn" them all.

## 6.6 The ratchet: the Double Ratchet with ML-KEM in each step

Each party's **ratchet key pair** is *two* key pairs generated together: an X25519 pair and an ML-KEM-768
pair. Every message header carries the sender's current ratchet X25519 public key and ML-KEM
encapsulation key.

**The normal root step.** When a party starts a new sending chain, it generates a new ratchet key pair and
computes:

```
dh        = DH(my_new_x25519, their_x25519)
(ct, ss)  = ML-KEM-768.Encaps(their_encapsulation_key)
RK, CK    = HKDF( salt = RK, ikm = dh || ss, info = "PQSignal-v1 root" || T || ct, length = 64 )
```

The receiver computes the same thing with `ss = Decaps(my_decapsulation_key, ct)`, then **immediately
deletes that decapsulation key** (forward secrecy). `ct` goes into the info because of ML-KEM's weak
binding (4.3).

**Alice's first step** is special, because Bob has no ratchet KEM key yet. His "ratchet key" is his
SPK_B:

```
RK, CK_send = HKDF( salt = SK, ikm = DH(Alice_ratchet, SPK_B),
                    info = "PQSignal-v1 root alice-first" || T, length = 64 )
```

This is still post-quantum secret, because SK already contains SS1 and SS2.

**Bob's first step** is where Alice gets authenticated (6.7).

**Message keys** (the symmetric ratchet):

```
MK  = first 32 bytes of HMAC-SHA-512(CK, 0x01)
CK' = first 32 bytes of HMAC-SHA-512(CK, 0x02)
aes_key || nonce = HKDF(ikm = MK, info = "PQSignal-v1 message keys", length = 32 + 12)
associated_data  = encode(T, header bytes)
```

Truncating an HMAC output is safe: any part of a pseudorandom output is still pseudorandom.

**The header** contains: version, ratchet X25519 public key, ML-KEM-768 encapsulation key, `ct` (if this
chain started with a KEM step), CT3 (only on Bob's first chain), PN, N, and the confirmation tag (only on
Alice's first chain after she receives CT3). The KEM fields are **repeated in every message of a chain**,
so a lost first message doesn't stop healing. The receiver only processes them when the ratchet public
key is new. That costs about 2.3 KB per message: the price of simplicity (5.5).

**Out-of-order messages:** skipped message keys are stored up to `MAX_SKIP`. Decryption always works on a
copy of the state (5.4).

## 6.7 Bob's first step and CT3

When Bob processes Alice's first message, he makes his first sending chain:

```
dh          = DH(Bob_new_x25519, Alice_ratchet_x25519)
(ct,  ss)   = ML-KEM-768.Encaps(Alice_ratchet_encapsulation_key)
(CT3, SS3)  = ML-KEM-1024.Encaps(IKK_A)                 Alice's long-term KEM key
RK, CK_send, K_conf = HKDF( salt = RK, ikm = dh || ss || SS3,
                            info = "PQSignal-v1 root bob-first" || T || ct || CT3 || IKK_A,
                            length = 96 )
```

Every message on this chain carries CT3.

**Why SS3 must go in here, Bob's *first* sending chain.** Think about an impersonator who pretends to be
Alice. They chose EK_A themselves and encapsulated CT1 and CT2 themselves, so they know SS1 and SS2. With
Shor they also know DH1. **They know SK.** So anything Bob encrypted under keys derived only from SK
would be readable by the impersonator. Mixing SS3 into Bob's *very first* chain means even Bob's first
reply needs SS3, which only the real Alice (holder of IKK_A's private key) can compute.

**Result:** before Alice is confirmed, Bob may be *shown* forged messages (flagged "unverified"), but
nothing Bob writes ever leaks to the impersonator.

## 6.8 Confirmation and retroactive verification

When Alice receives Bob's first chain, she computes `SS3 = Decaps(IKK_A, CT3)`, runs the same bob-first
step and obtains K_conf. Every message on her **next** sending chain carries:

```
tag = HMAC-SHA-512( K_conf, encode("PQSignal-v1 confirm", T, CT3) )
```

If she has nothing to say, her client sends an empty message automatically.

**Bob's view of each session:**

| State | Meaning | Leaves the state when |
|---|---|---|
| UNCONFIRMED | Alice's messages are shown as "unverified". Bob's messages are already safe. | a valid tag arrives, giving CONFIRMED; or the timeout or message limit is reached, giving TIMED_OUT |
| CONFIRMED | Every message in the session, past and future, is verified | (final) |
| TIMED_OUT | **Impersonation warning.** Confirmation never came. | a valid tag still arrives later, giving CONFIRMED (Alice was just offline) |
| FAILED | A message decrypted correctly on Alice's post-CT3 chain, but its tag was missing or wrong: a protocol violation | (final; the session is closed) |

**How Bob tells which chains need a tag.** Alice can only start a new sending chain after receiving one of
Bob's ratchet keys. So Alice's **second** receiving chain (as Bob sees it) is necessarily her first chain
after CT3, and its messages must carry the tag. Late messages from her *first* chain carry no tag and are
accepted as unverified.

**Why garbage never moves a session to FAILED:** if AEAD decryption fails, the message is simply
discarded and the state is untouched. Otherwise an attacker could destroy any session by sending one bad
packet. **In practice, the impersonation alarm is TIMED_OUT, not FAILED.** A forger can't produce *any*
valid message on a post-CT3 chain, so their session just never gets confirmed.

**Why retroactive verification is sound:**
1. A session created by an impersonator can never be confirmed, because confirmation needs SS3.
2. Nobody can inject a message into a *genuine* session without knowing SK, and SK depends on SS1 and SS2,
   which only Alice (who encapsulated them) and Bob (who decapsulated them) know.
3. So once a session is confirmed, it's genuine, and *every* message in it, including the earlier
   unverified ones, came from Alice.

**Several sessions with one peer:** sessions are stored per peer and keyed by T, and are never merged.
Each peer has one **active** session (the one Bob sends on). A new UNCONFIRMED session **never** replaces
a CONFIRMED active one, and a new session becomes active only once it's confirmed (or if it's the only
one). At most `MAX_UNCONFIRMED_SESSIONS_PER_PEER` unconfirmed sessions are kept per peer, so a forger
can't fill Bob's storage.

**Automatic messages:**
- Bob sends an empty reply as soon as a new session is created (it carries CT3).
- Alice sends an empty confirmation as soon as she processes CT3, unless she already has a message to
  send.
- Optionally, after `AUTO_HEAL_AFTER_RECEIVED` messages received without replying, a client sends an
  empty message to advance the ratchet (used to demonstrate healing).

Inside the ciphertext, a content-type byte marks "text" or "control", so the server can't tell automatic
messages apart *by type* (it can still guess from size and timing, which is a known metadata leak).

## 6.9 Rotation, grace periods and replay

- SPKs and PQSPKs are replaced every `SIGNED_PREKEY_ROTATION_SECONDS`. The previous one is kept for
  `SIGNED_PREKEY_GRACE_SECONDS`, so messages already in flight still decrypt.
- Each PQSPK has its **own replay table**, deleted **together with** its private key. Once the private
  key is gone, a replayed message can't be decapsulated at all, so the table is no longer needed.
- One-time prekeys need no replay table: they're deleted after use, so a replay names an unknown ID.
- The client refills OPKs and PQOPKs when the server's count drops below `PREKEY_REFILL_THRESHOLD`.

## 6.10 The server

The server is **untrusted** and only ever sees public keys and ciphertexts. It's a FastAPI app with SQLite
storage:

| Endpoint | What it does |
|---|---|
| `POST /register` | stores a new user's identity public keys and signed prekeys; returns a random account token |
| `POST /prekeys` | adds more one-time prekeys (requires the token) |
| `PUT /signed-prekeys` | replaces the SPK and PQSPK after rotation (requires the token) |
| `GET /prekeys/count` | how many one-time prekeys are left (requires the token) |
| `GET /bundle/{user_id}` | returns a bundle and removes one OPK and one PQOPK inside a single transaction |
| `POST /messages` | accepts an encrypted message for another user (requires the token) |
| `GET /messages` | lists the user's waiting messages (they stay until acknowledged) |
| `POST /messages/ack` | deletes messages the client has processed |
| `WS /ws` | live connection: pushes waiting and new messages, accepts messages and acknowledgements |

The server stores every prekey as an **opaque blob**: it never parses a key. Messages stay in the
database until the recipient acknowledges them, so a dropped connection never loses one.

## 6.11 The client

A command-line program. It stores the user's keys and sessions in a local JSON file (private keys are
not encrypted on disk; that's a stated limitation). Commands:

| Command | What it does |
|---|---|
| `register` | create an identity and upload keys |
| `send <user> <text>` | send a message (starts a session if needed) |
| `chat <user>` | interactive chat |
| `inbox` | receive and show pending messages |
| `safety <user>` | show the safety number and the QR payload |
| `status` | sessions and their confirmation states |

Every incoming message is shown with its verification badge: `[verified]`, `[unverified]`, or a warning.

## 6.12 The quantum attacker simulator

We can't run Shor, so we use an **oracle model**. The simulator has an oracle that, given any X25519 or
Ed25519 public key, returns its private key. That is exactly the power Shor's algorithm would give.

**How the oracle "knows" private keys:** inside a simulation, the simulator temporarily replaces our key
generation functions with versions that also *record* every classical key pair they create. The real
code has no hooks, and never imports the simulator (a test checks this). The oracle has no power over
ML-KEM or ML-DSA keys, because Shor doesn't either.

**The PQ-off variant** is a separate, frozen copy of plain classical X3DH plus the Double Ratchet, with
its own version byte. The real client rejects that version, so there's no "switch" in the real code that
an attacker could flip.

**Attack modes**, each run against PQ-off and PQ-on:

| Mode | What the attacker does |
|---|---|
| Harvest now, decrypt later | records everything, then uses the oracle on every recorded public key and tries to rebuild the keys |
| Impersonate Bob | acts as the server, forges Bob's Ed25519 prekey signature with the oracle, and swaps in its own prekeys |
| Impersonate Alice | uses the oracle to get Alice's IK private key and starts a session "as Alice" |
| State theft | copies a party's complete state mid-conversation, then follows the conversation passively using the oracle |
| Replay | resends a recorded initial message |
| Downgrade | removes the PQ prekey from Bob's bundle |

To follow a conversation, the attacker uses a **passive follower**: it recomputes every ratchet step from
the public headers, using the oracle for each X25519 private key and stolen state for everything else. It
succeeds while it holds every secret a step needs, and fails as soon as a step needs an ML-KEM secret it
doesn't have.

---

# Part 7: Security analysis

## 7.1 Threat model

The attacker:
- controls the **network and the server**: can read, record, drop, delay, reorder, change and inject any
  message, and can hand out fake prekey bundles;
- has a **large quantum computer**: recovers any X25519 or Ed25519 private key from its public key
  (Shor), and gets a square-root speedup on searches (Grover);
- may **steal a device's full state** at some moment (state compromise).

The attacker **cannot** break ML-KEM, ML-DSA, AES-256 or SHA-512, and cannot run code inside a client.

## 7.2 The single argument behind almost every claim

> Each key is the output of HKDF over several secrets concatenated together. If the attacker is missing
> **even one** of those secrets, the key looks completely random to them.

So each security claim reduces to the question: **which secret is the attacker missing?**

| Claim | The secret the attacker lacks | Conditions |
|---|---|---|
| **Secrecy against harvest-now-decrypt-later** | SS1 and SS2, then every later ratchet `ss` | — |
| **Bob is authenticated** (implicitly, from the first message) | SS1 (his ML-DSA-signed PQ prekey) and SS2 (his identity key). SS2 keeps this true even if a PQ prekey's secret is stolen | Alice has the real IKK_B (TOFU or verified safety number) |
| **Alice is authenticated** (after one round trip, retroactively) | SS3: only Alice can decapsulate CT3 | Bob has the real IKK_A |
| **Forward secrecy** | deleted one-time prekeys, KEM decapsulation keys, chain keys and message keys | prekeys and keys actually deleted |
| **Post-compromise security** | the fresh `ss` of a chain encapsulated to a ratchet key generated *after* the theft | the attacker stays passive; it can still read the next chain in each direction (those are encapsulated to keys it stole), then it is locked out |
| **KCI resistance, after confirmation** | SS3: Bob's long-term keys don't reveal it, because Bob chose it with fresh randomness | — |
| **Never weaker than X3DH** | all the X3DH DH terms are still inputs | HKDF acts as a combiner (dual-PRF) |
| **Offline deniability** | (no secret needed: see 7.5) | — |

**Downgrade resistance** comes from **policy**, not from cryptography. Alice refuses bundles without a
PQ prekey, Bob refuses initial messages without CT1 and CT2, every message's version byte is checked, and
the version is part of T.

## 7.3 Walking through key attacks

**A quantum attacker recorded everything (HNDL).** With Shor they compute DH1 to DH4 and every ratchet
DH. They can't compute SS1 or SS2 (ML-KEM), so SK is unknown. Every later root key depends on SK, so the
whole conversation stays secret.

**An active quantum attacker pretends to be Bob.** They can forge Bob's Ed25519 prekey signatures, but
not his ML-DSA signatures, so Alice rejects fake prekeys. If they pass along Bob's genuine bundle instead,
they still can't decapsulate CT2 (IKK_B), so they can't compute SK.

**An active quantum attacker pretends to be Alice.** They know IK_A's private key (Shor), and they
created SS1 and SS2 themselves, so they **can** produce a first message that Bob accepts. This is the
**known gap**. But:
- Bob shows it as **unverified**;
- Bob's reply is encrypted under keys that include SS3, so the attacker can't read it;
- the attacker can never send a valid confirmation, so the session ends as **TIMED_OUT** and the user is
  warned.

**The attacker stole Bob's long-term keys and tries to impersonate Alice to Bob (KCI).** Before
confirmation, this works (DH1 can be computed from SPK_B's private key; this is inherited from X3DH).
After confirmation it can't work, because SS3 isn't derivable from Bob's keys.

## 7.4 Known limitations (say these before an examiner does)

1. **Alice's first messages are only classically authenticated until confirmation.** Contained by the
   unverified flag, the SS3 rule and the timeout. With only FIPS 203 and 204, and keeping deniability,
   this round trip is unavoidable (4.3).
2. **Online deniability fails** (7.5).
3. **The last-resort PQSPK** gives weaker forward secrecy, and needs the replay table.
4. **Automatic messages leak when a user is online.**
5. **No metadata protection:** the server sees who talks to whom, when, and the message sizes.
6. **No group chats and no multiple devices per user.**
7. **Python can't securely wipe secrets from memory**, and private keys are stored unencrypted on disk.
8. **Identity trust** relies on comparing safety numbers, or else on trusting the server for the first
   key (TOFU).
9. **Bandwidth:** about 15 KB bundles and about 2.3 KB extra per message.

## 7.5 Deniability in detail

**Offline deniability:** after the conversation, could Bob convince a judge that Alice took part, using
the transcript and his own keys? No. Bob could have produced every value himself:
- CT2 and CT3: anyone can encapsulate to a public key, and Bob can decapsulate CT2 himself.
- DH1: Bob can compute it as DH(SPK_B, IK_A) using his own private key.
- The confirmation tag and all message keys: Bob knows SS3 because he created it.

So the transcript proves nothing to an outsider. The same argument works for Alice. The ML-DSA signatures
cover only *prekeys*, which Bob publishes anyway, not the conversation.

**Online deniability fails:** a judge working with Bob **in real time** can create CT3 themselves and
give it to Bob to send, keeping SS3. When Alice's client sends a valid confirmation, the judge learns that
the real Alice took part at that moment. Classical X3DH isn't online-deniable either, so this isn't a
regression. We claim **offline** deniability only.

## 7.6 Why the last-resort prekey is weaker

A PQOPK is deleted after one use, so a later theft of Bob's device can't reveal it. The PQSPK is reused
for a whole rotation period. If an attacker records sessions that used the PQSPK, then later steals the
PQSPK private key **and** IKK_B **and** has a quantum computer, they can decrypt those sessions. Rotation
and deletion limit the window.

## 7.7 What the simulator shows, and what it doesn't

**It shows:** each defence is wired correctly. With the PQ parts removed (the PQ-off variant), the same
attacks succeed, so the post-quantum parts are what stop them. It also honestly shows the one attack that
*partly* succeeds with PQ on (impersonating Alice's first message) and how it's contained.

**It doesn't show:** that ML-KEM or ML-DSA are actually quantum-secure (that's an assumption), or that
there are no side channels. The oracle is a *model* of Shor, not a simulation of quantum physics. The
attacks are also only the ones we thought of, so the simulator is a demonstration, not a proof.

## 7.8 What ProVerif proves, and what it doesn't

**ProVerif** is an automatic tool for *symbolic* protocol analysis. Messages are terms, cryptography is
perfect ("you can decrypt only with the key"), and the attacker controls the network (the **Dolev-Yao**
model). It explores *all* possible interleavings of protocol runs, including infinitely many sessions.

**Our model** (`proverif/handshake.pv`) covers the handshake, Bob's first step and confirmation. We model
the quantum attacker by **giving the attacker every X25519 and Ed25519 private key**. In the symbolic
world, that's exactly what Shor does. Since this attacker can compute **every** Diffie-Hellman value
itself, DH outputs add nothing against it. So the model keeps the classical public keys only as public
values bound into T, and leaves the DH outputs out of the key derivations. (The real protocol keeps
them, which is what protects against a classical attacker. Modelling them made ProVerif's search
diverge without changing any answer.) To make the model stronger, the attacker **also gets Bob's PQ
prekey secret** (a prekey compromise). One-time prekeys are left out of the model.

**Queries:**
1. **Secrecy:** the attacker never learns the key protecting the first message.
2. **Agreement (Alice authenticated):** if Bob reaches CONFIRMED with Alice under transcript T, then Alice
   really ran the protocol with Bob under T. This is checked as *injective* agreement: each confirmation
   corresponds to a distinct run by Alice.
3. **Agreement (Bob authenticated):** if Alice accepts Bob's reply under T, then Bob really ran the
   protocol with Alice under T.
4. **Reachability checks:** each final event *can* happen. Without these, a broken model in which nothing
   ever happens would make every query trivially "true" (a **vacuous proof**).

**Mutation checks:** we deliberately weaken the model and check that ProVerif **finds an attack**:
- **without SS3** in Bob's first step: an impostor using Alice's classical keys can read Bob's reply and
  confirm the session;
- **CT2 sent to the PQ prekey instead of Bob's identity key** (so nothing depends on IKK_B): with Bob's
  PQ prekey compromised, an attacker can impersonate Bob and read Alice's first message.

This shows the queries really depend on those parts. Each mutation breaks only the properties of the
part it removes: without SS3, Alice's message stays secret; without CT2's identity key, Bob's reply stays
secret. The mutations are generated from the real model by exact text replacements
(`proverif/run_models.py`), so they never drift out of sync with it. All ten checks run in about 30
seconds.

**What the model taught us about CT2:** Bob's PQ prekeys carry ML-DSA signatures, so SS1 *alone* already
authenticates Bob against a quantum attacker, *as long as the prekey's secret is safe*. CT2's real job is
to keep Bob authenticated even if a prekey secret is stolen. A last-resort prekey, in particular, lives
for a whole rotation period. Without CT2, ProVerif finds that attack.

**ProVerif does not prove:**
- computational security (it assumes the cryptography is perfect);
- KEM binding failures (a symbolic KEM is perfectly binding, which is exactly why our code hashes CTs and
  keys into T anyway);
- the ratchet (not modelled);
- that the Python code matches the model.

---

# Part 8: Map of the codebase

```
PQ-Signal/
├── pqsignal/                     the protocol library (pure computation, no networking)
│   ├── constants.py              every size, label and limit
│   ├── encoding.py               canonical length-prefixed encoding
│   ├── errors.py                 all exception types
│   ├── primitives/               the ONLY place cryptographic libraries are called
│   │   ├── dh.py                 X25519
│   │   ├── sig.py                Ed25519, ML-DSA-87, and the hybrid signature
│   │   ├── kem.py                ML-KEM-768 and ML-KEM-1024
│   │   ├── kdf.py                HKDF-SHA-512 and HMAC-SHA-512
│   │   └── aead.py               AES-256-GCM
│   ├── keys.py                   identity and prekey generation, signing, bundles
│   ├── fingerprint.py            fingerprints, safety numbers, QR payload
│   ├── messages.py               wire formats: prefix, header, messages
│   ├── handshake.py              Alice's and Bob's handshake steps, T and SK
│   ├── ratchet.py                the Double Ratchet with ML-KEM steps
│   └── session.py                sessions, confirmation, retroactive verification
├── server/
│   ├── store.py                  SQLite storage: users, prekeys, message queue
│   └── app.py                    FastAPI endpoints and the WebSocket relay
├── client/
│   ├── storage.py                saves and loads the local user state (JSON)
│   ├── net.py                    HTTP and WebSocket calls to the server
│   ├── messenger.py              what a user does: register, send, receive, refill
│   ├── cli.py                    the command-line interface
│   └── demo.py                   a scripted walk-through against a running server
├── simulator/
│   ├── oracle.py                 the "Shor" oracle and key recording
│   ├── classical_variant.py      frozen classical X3DH and Double Ratchet (PQ-off)
│   ├── follower.py               the passive follower that recomputes ratchet keys
│   ├── attacks.py                the six attack modes
│   ├── harvest.py                record a conversation, attack single messages ("Run Shor")
│   └── __main__.py               python -m simulator
├── ui/                           the demo website (Part 10)
│   ├── device_core.py, device_app.py      one user's "phone"
│   ├── protected_state.py        the password-encrypted state file
│   ├── inspector.py              the "Under the hood" drawer
│   ├── attacker_app.py           the quantum attacker console
│   └── static/                   HTML, CSS and JavaScript
├── proverif/
│   ├── handshake.pv              the ProVerif model
│   └── run_models.py             runs the model and its mutations, checks every result
├── bench/bench.py                sizes and timings
├── tests/                        one test file per module, plus test vectors
└── docs/                         this guide, the interface contracts and the decision log
```

**How the pieces connect:**

```
cli.py ──► messenger.py ──► net.py ──HTTP/WebSocket──► server/app.py ──► server/store.py
               │
               ▼
          session.py ──► handshake.py ──► keys.py ──► primitives/*
               │              │
               └────► ratchet.py ──► messages.py, encoding.py, constants.py
```

- `primitives/` knows nothing about the protocol: it wraps algorithms.
- `handshake.py` produces SK and T. `ratchet.py` turns SK into per-message keys.
- `session.py` combines them and adds the confirmation rules.
- `messenger.py` adds storage and networking.
- The server never imports `handshake`, `ratchet` or `session`: it never sees a secret.

**Recommended reading order:**
1. `constants.py`, `encoding.py`, `errors.py`: the vocabulary.
2. `primitives/*` with Part 2 of this guide open.
3. `keys.py`, then `fingerprint.py`.
4. `messages.py`, then `handshake.py` with 6.5 open. This is the most important file.
5. `ratchet.py` with 5.4, 6.6 and 6.7 open.
6. `session.py` with 6.8 open.
7. `server/`, then `client/`.
8. `simulator/` with 6.12 and 7.7 open.
9. `tests/`: each test is a small, runnable example of one rule.
10. `proverif/handshake.pv` with 7.8 open.

---

# Part 9: Viva question bank

Answers are short on purpose: say the core idea, then offer details if asked.

## A. Python and engineering

**A1. Why are secrets `bytes` and never `str` or hex?**
Cryptographic functions operate on bytes. Text forms are easy to log by accident, to compare in the wrong
format, or to hash instead of the real key. We convert to base64 only at the JSON boundary (files and
network) and straight back.

**A2. Why raise exceptions instead of returning `None` or `False`?**
A return value can be ignored by mistake. An uncaught exception stops the program. In security code,
stopping on anything unexpected ("fail closed") is the safe default.

**A3. Why are some dataclasses frozen and others not?**
Parsed messages and public bundles must never change after creation, so they're frozen. Ratchet and
session state changes with every message, so it's mutable, and we update it only after a successful
decryption.

**A4. Why is all liboqs code inside `primitives/`?**
One place to audit, test against vectors, and replace. If we switched to another ML-KEM library, only
`kem.py` would change.

**A5. Why `os.urandom` or `secrets`, never `random`?**
`random` is a predictable generator (Mersenne Twister). After 624 outputs its future outputs can be
predicted. `os.urandom` uses the operating system's cryptographically secure generator.

**A6. Why `hmac.compare_digest` for tags?**
`==` returns at the first differing byte, so the time taken leaks how many leading bytes matched, which
would allow guessing a tag byte by byte. `compare_digest` takes constant time.

**A7. Why does the server pop bundles inside `BEGIN IMMEDIATE`?**
Two simultaneous requests could otherwise read the same one-time prekey before either deletes it. Taking
the write lock first makes "read and delete" atomic.

## B. Cryptography basics

**B1. What's the difference between a hash and a MAC?**
Anyone can compute a hash. A MAC needs a secret key, so a valid MAC proves the message came from a
key holder and wasn't changed.

**B2. Why HKDF instead of just hashing the shared secrets?**
HKDF is designed and analysed as a key derivation function: Extract concentrates the randomness, and
Expand produces as many independent keys as needed, separated by `info`. It also gives the combiner
property: the output is secure if any one input is secret.

**B3. What do salt and info each do in HKDF?**
Salt randomises the Extract step. In the ratchet the salt is the previous root key, which chains the
steps together. Info binds the output to a context, so different labels give unrelated keys.

**B4. What happens if an AES-GCM nonce is reused with the same key?**
XORing the two ciphertexts gives the XOR of the plaintexts, and the GHASH authentication key can be
recovered, which allows forgeries. That's catastrophic.

**B5. Then why is a deterministic nonce safe in your code?**
Each message key is used exactly once and then deleted. A (key, nonce) pair can never repeat, because the
key never repeats.

**B6. Why do you put the header in the associated data?**
The receiver must read the header before decrypting, so it can't be encrypted, but it must not be
changeable. Associated data is authenticated without being encrypted.

**B7. Explain Diffie-Hellman with numbers.**
p = 23, g = 5. Alice picks a = 6 and sends 5^6 mod 23 = 8. Bob picks b = 15 and sends 5^15 mod 23 = 19.
Alice computes 19^6 mod 23 = 2, Bob computes 8^15 mod 23 = 2. An eavesdropper would need to solve a
discrete logarithm.

**B8. Why reject an all-zero X25519 output?**
A malicious low-order public key forces the shared secret to all zeros, whatever your private key is.
Rejecting it stops an attacker from forcing a known value into the key derivation.

**B9. Why is a signature non-deniable but a MAC deniable?**
Anyone can verify a signature with a public key, and only the signer could have made it. A MAC can be
computed by *either* holder of the shared key, so it proves nothing to a third party.

**B10. Why canonical, length-prefixed encoding?**
Plain concatenation is ambiguous: ["ab","c"] and ["a","bc"] both give "abc". Length prefixes make every
field list encode uniquely, so hashes and signatures cover exactly one meaning.

## C. Quantum threats

**C1. What does Shor's algorithm break?**
Factoring and discrete logarithms, including the elliptic-curve kind. So it breaks RSA, DH, X25519,
Ed25519 and ECDSA completely, in polynomial time.

**C2. What does Grover's algorithm do to AES-256?**
It reduces brute-force search from 2^256 to about 2^128 steps, which is still infeasible. That's why we
use 256-bit symmetric keys.

**C3. What is harvest-now-decrypt-later, and why does it make confidentiality urgent but not
authentication?**
Encrypted data recorded today can be decrypted once a quantum computer exists. Authentication only
matters during a live session, so forging later doesn't change the past.

**C4. If authentication isn't urgent, why make it post-quantum?**
Once quantum computers exist, every *new* conversation needs it, and protocols take years to deploy. Our
project closes the gap Signal still has, and that's the project's contribution.

**C5. Why hybrid instead of only post-quantum?**
The PQ schemes are young (SIKE was broken in 2022). Hybrid means an attacker must break both the classical
and the PQ scheme, so we're never weaker than classical Signal.

**C6. Where else does Grover affect your design?**
Safety numbers. A roughly 100-bit displayed number gives only about 2^50 second-preimage security against
Grover, so the QR code carries the full 512-bit fingerprints.

## D. Post-quantum cryptography

**D1. Explain LWE in one sentence and give the toy example.**
Solving `b = A·s + e mod q` for s is hard when e is small random noise. With q = 17 and s = (2,3), the
samples ((5,8), 1), ((3,11), 4), ... are easy to make but hard to invert at large sizes. To decrypt a bit,
subtract u·s and see whether the result is near 0 or near q/2.

**D2. What's Module-LWE, and why use it instead of plain LWE?**
LWE over vectors of polynomials in Z_q[X]/(X^256+1). The structure gives much smaller keys and fast NTT
multiplication, while hardness is still believed to hold.

**D3. Why can't a KEM authenticate the encapsulator?**
Anyone can encapsulate to a public key. The encapsulator chooses the secret, so the ciphertext proves
nothing about who made it. A KEM only authenticates the *decapsulator*.

**D4. What does the Fujisaki–Okamoto transform do?**
It turns a passively secure encryption scheme into an actively secure (IND-CCA2) KEM. Decapsulation
re-encrypts and compares, and rejects anything that doesn't match.

**D5. What is implicit rejection, and why does it matter here?**
On an invalid ciphertext, ML-KEM returns a pseudorandom key instead of an error, so attackers get no
validity oracle. In our protocol, a tampered ciphertext gives a wrong key, and the next AEAD decryption
fails.

**D6. Why must the KEM be CCA-secure in your protocol specifically?**
Alice's client confirms automatically after decapsulating CT3. A malicious Bob could send modified CT3
values and watch whether the confirmation matches. CCA2 security guarantees this teaches him nothing.

**D7. What is KEM binding, and how does your design handle it?**
Whether the shared secret pins down the ciphertext and the public key. ML-KEM's binding fails against
maliciously generated keys (Schmieg 2024; Cremers et al. 2024). We put every ciphertext and public key
into T and into the HKDF info, so binding never depends on the KEM.

**D8. Why ML-KEM-1024 in the handshake but ML-KEM-768 in the ratchet?**
The handshake happens once and protects long-term secrets, so we use category 5, matching ML-DSA-87. The
ratchet keys travel in every header, so 768 (category 3) is the size/security balance Signal also chose.

**D9. Why ML-DSA-87 and not ML-DSA-65?**
To match ML-KEM-1024's category 5. It's only used on prekeys, so the size costs only in the bundle.

**D10. Why are post-quantum keys and signatures so big?**
Lattice security needs high dimension: hundreds of coefficients per polynomial. ML-KEM-1024's
encapsulation key is 4 × 256 coefficients × 12 bits + 32 = 1568 bytes. An X25519 key is 32.

## E. Signal background

**E1. What does each of DH1–DH4 do?**
DH1 = (IK_A, SPK_B) authenticates Alice. DH2 = (EK_A, IK_B) authenticates Bob. DH3 = (EK_A, SPK_B) gives
forward secrecy. DH4 = (EK_A, OPK_B) gives extra forward secrecy and replay protection.

**E2. What happens if you drop DH1?**
Nothing would authenticate Alice: anyone could start a session claiming to be her.

**E3. Why is F (32 bytes of 0xFF) there?**
In Signal it separates the KDF input from XEdDSA signatures that share the same key. We use separate
Ed25519 keys, so the original reason doesn't strictly apply. We keep F to stay identical to the PQXDH
construction and its analysis.

**E4. What did PQXDH add, and what did it leave out?**
One ML-KEM encapsulation, so harvest-now-decrypt-later fails. It left authentication classical.

**E5. How does the symmetric ratchet give forward secrecy?**
Each message key comes from a one-way HMAC chain, and old chain and message keys are deleted. A later
theft can't run the chain backwards.

**E6. How does the DH ratchet give post-compromise security, and why does it fail against a quantum
attacker?**
Each new ratchet DH adds a secret the thief doesn't have. With Shor, the attacker computes the new
private key from the public key in the header, so nothing new is secret.

**E7. What are skipped message keys, and why limit them?**
Keys stored for messages that haven't arrived yet. Without a limit, a fake header with a huge message
number would force the receiver to compute and store millions of keys (denial of service).

**E8. What are SPQR and the Triple Ratchet, and why didn't you build them?**
SPQR is Signal's separate ML-KEM ratchet, sending keys in erasure-coded chunks. The Triple Ratchet mixes
its key with the Double Ratchet's key. We put ML-KEM inside each DH step instead: one state machine,
healing every round trip, far simpler to verify. It costs about 2.3 KB per header.

## F. Our handshake

**F1. What does CT2 add?**
Encapsulation to Bob's long-term ML-KEM key, so only the real Bob can derive SK. Since Bob's PQ prekeys
are ML-DSA-signed, SS1 alone already authenticates him while the prekey's secret is safe. CT2 keeps
Bob authenticated **even if a prekey secret is stolen** (a last-resort prekey lives for a whole
rotation period), and it doesn't depend on prekey signatures at all. ProVerif finds an attack without it.

**F2. Why is CT1 in T if SS1 is already in the key?**
ML-KEM's shared secret doesn't reliably bind the ciphertext. Hashing CT1 into T makes the key depend on
the exact ciphertext.

**F3. Why does T contain IKS when IKS isn't used in key agreement?**
The identity is the whole tuple (IK, IKS, IKK), and the safety number covers all of it. Binding the full
tuple means the session belongs to exactly the identity the user verified.

**F4. What is "initiator" doing in T?**
Role separation: Alice's and Bob's views of a session can't be confused or reflected.

**F5. Why does Bob rebuild T from his own stored keys?**
If he used the keys Alice *claims* he used, an attacker could make him compute a transcript over keys he
never published. Using his own copies, a mismatch simply means decryption fails.

**F6. Why must Alice refuse a bundle without a PQ prekey?**
Otherwise a malicious server could strip the PQ prekey and downgrade the session to classical X3DH. The
refusal is our downgrade protection.

**F7. Why delete one-time prekeys only after a successful decryption?**
So garbage messages naming Bob's prekey IDs can't burn all his one-time keys.

**F8. How does Bob handle Alice's repeated prefix?**
He hashes the prefix bytes (prefix_id) and looks for an existing session before doing anything else. If
he finds one, he skips the handshake and just decrypts. He can't use T for the lookup because it needs
the deleted one-time prekeys' public keys.

**F9. How do you stop replays of an initial message?**
One-time prekeys are deleted, so a replay names an unknown ID. For the last-resort PQSPK, a per-PQSPK
replay table stores SHA-256(EK_A || CT1). If a session still exists, the ratchet rejects the duplicate
message number.

**F10. What happens to messages in flight during a signed-prekey rotation?**
The previous SPK and PQSPK are kept for a grace period, so they still decrypt. The PQSPK's replay table is
deleted together with its key. After that, a replay can't be decapsulated at all.

## G. The ratchet

**G1. What goes into a normal root step?**
`HKDF(salt = RK, ikm = DH || ss, info = label || T || ct)`, where DH is the new ratchet DH, and ss and ct
come from an ML-KEM-768 encapsulation to the peer's latest encapsulation key.

**G2. Why pair the KEM key with the DH ratchet key?**
They're generated, sent and replaced together. One "ratchet key" concept, no separate epoch counter, no
second state machine.

**G3. Why is `ct` in the root-step info?**
The same binding reason as CT1: the key must depend on the exact ciphertext.

**G4. What does an attacker who steals the state at message k see, and when are they locked out?**
The stolen state holds the newest ratchet keys of *both* sides (its own key pair, and the peer's public
key with a chain derived from it). So the thief can still read the next new chain in each direction:
both are encapsulated to ML-KEM keys that were in the stolen state. After that, each side has made a
ratchet key the thief never saw, and the other side encapsulates to it. From then on the thief is
locked out for good, provided it stayed passive. The simulator shows exactly this: 2 of 12 later
messages read, then nothing.

**G5. Why repeat the encapsulation key and `ct` in every message of a chain?**
If the first message of a chain is lost, any later message still carries what's needed for the step.
The cost is about 2.3 KB per message.

**G6. Why is Alice's first ratchet step only DH?**
Bob has no ratchet KEM key yet (his initial ratchet key is SPK_B). It's still post-quantum secret, because
the salt is SK, which contains SS1 and SS2.

**G7. If ML-KEM were broken tomorrow, what would you lose?**
Post-quantum protection only. Every classical guarantee remains, because the X25519 DH terms are still in
every derivation. That's the point of hybrid.

## H. Confirmation and sessions

**H1. Why must SS3 enter Bob's *first* sending chain?**
An impersonator of Alice knows SK (they created SS1 and SS2, and Shor gives DH1). Anything encrypted only
under SK-derived keys would leak to them. With SS3 in Bob's first chain, even his first reply needs Alice's
IKK private key.

**H2. Prove that a confirmed session's earlier messages came from Alice.**
Confirmation needs SS3, so only Alice can confirm, and an impersonator's session never confirms. Injecting
into a genuine session needs SK, which needs SS1 and SS2, known only to Alice and Bob. So a confirmed
session is genuine, and all its messages came from Alice.

**H3. Why doesn't a failed AEAD decryption move a session to FAILED?**
Anyone can send garbage. If garbage killed sessions, an attacker could destroy any conversation with one
packet. We discard it and keep the state unchanged.

**H4. Then what actually detects an impersonator?**
The timeout. A forger can never produce a valid post-CT3 message, so the session stays UNCONFIRMED until
it becomes TIMED_OUT and the warning appears.

**H5. When is a tag required, and how does Bob know?**
On every message of Alice's second receiving chain (as Bob sees it). Alice can only start that chain
after receiving Bob's first ratchet key, so it's necessarily after CT3. Late messages from her first chain
need no tag.

**H6. What stops a tag from one session being reused in another?**
The tag is an HMAC over T and CT3 under K_conf, all of which are unique to the session.

**H7. Can a new unconfirmed session replace a confirmed one?**
No. It becomes active only when confirmed, and each peer has a limited number of unconfirmed sessions.

**H8. Does the automatic confirmation hurt deniability?**
Not offline deniability: Bob could compute the tag himself. It does make online deniability fail, because
a judge supplying CT3 in real time learns that Alice is participating.

## I. Security analysis

**I1. State your threat model.**
The attacker controls the network and the server, has a quantum computer (Shor and Grover), and may steal
a device's state. They can't break ML-KEM, ML-DSA, AES-256 or SHA-512.

**I2. Give the one argument behind most of your claims.**
Every key is HKDF over several secrets. If the attacker lacks any one of them, the key is pseudorandom to
them. Then for each attack we name the secret they lack.

**I3. Is the protocol KCI-resistant?**
Only after confirmation. Before it, a thief of Bob's SPK can compute DH1 and impersonate Alice (inherited
from X3DH). After it, SS3 is needed, and Bob's long-term keys don't reveal it.

**I4. Why is your PCS only against passive attackers?**
An attacker with the current state can replace the next ratchet keys with their own and stay in the
conversation. Every PCS protocol, including Signal's, shares this limit.

**I5. Explain offline versus online deniability for your protocol.**
Offline: Bob could have created every value in the transcript himself, so it proves nothing. Online: a
judge cooperating with Bob live can supply CT3 and verify Alice's automatic confirmation.

**I6. Why is your protocol never weaker than X3DH?**
All four X3DH DH terms remain in the key derivation, and the HKDF combiner is secure if any one input is
secret.

**I7. Is this "quantum secure" as the assignment asks?**
Yes, against the stated attacker. Confidentiality, forward secrecy and post-compromise security are
post-quantum from the first message. Bob is PQ-authenticated immediately, and Alice after one round trip.
That's stronger than deployed Signal. The remaining gap is a consequence of using only standard
algorithms and keeping deniability.

## J. Simulator and ProVerif

**J1. Isn't the simulator tautological?**
It demonstrates that each defence is wired correctly, and that removing the PQ parts makes the same
attacks succeed. It also shows the one attack that partly succeeds with PQ on, and how it's contained. It
is a demonstration, not a proof.

**J2. How does the oracle get private keys, and can it leak into the real client?**
During a simulation it temporarily wraps our classical key-generation functions to record key pairs. The
real code has no hooks and never imports the simulator, and a test checks the import graph.

**J3. Why does PQ-off state theft last forever?**
The follower uses the oracle to recover each new ratchet private key from the headers, so the classical
"fresh secret" is never secret.

**J4. How did you model a quantum attacker in ProVerif?**
The attacker gets every Ed25519 key and can compute every DH value, so the model keeps classical keys
only as public values in T. Symbolically, that's what Shor provides. We also give the attacker Bob's PQ
prekey secret, to model a prekey compromise.

**J5. How do you know a ProVerif "true" isn't vacuous?**
Reachability queries show each event can actually happen, and two mutation models (Bob's first step
without SS3; CT2 sent to the prekey instead of the identity key) produce attacks.

**J6. What doesn't ProVerif prove about your system?**
Computational security, KEM binding failures (a symbolic KEM is perfectly binding), the ratchet, and
that the Python code matches the model.

## K. Testing and live changes

**K1. Which official test vectors do you use?**
RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 5869 (HKDF, SHA-256 cases) with Wycheproof for HKDF-SHA-512,
RFC 4231 (HMAC-SHA-512), NIST GCM and Wycheproof for AES-256-GCM, and NIST ACVP vectors for ML-KEM (key
generation, decapsulation, encapsulation-key check) and ML-DSA-87 (signature verification).

**K2. How do you test randomised operations against official vectors?**
Deterministic operations (decapsulation, verification, the key check) are tested directly. For ML-KEM key
generation, our liboqs version accepts the seed (d || z), so the ACVP key-generation vectors are used too.
Encapsulation and ML-DSA signing can't be given their randomness through the library. So we cross-check
them in both directions against independent implementations (kyber-py and dilithium-py), and test their
properties (sizes, round trips, tamper detection).

**K3. "Remove SS3 from Bob's first step." What breaks?**
Bob's reply becomes readable by an impersonator who knows SK. The test
`impersonator cannot read Bob's reply` fails, and the simulator's impersonate-Alice mode shows the
attacker reading the reply.

**K4. "Accept a bundle with only the Ed25519 half of the signature." What breaks?**
A quantum attacker can forge Ed25519 and swap prekeys. The hybrid-signature tests and the impersonate-Bob
simulation fail.

**K5. "Change MAX_SKIP to 5." What happens?**
Only `constants.py` changes. Messages more than 5 ahead in a chain are rejected, and the MAX_SKIP test
uses the constant, so it still passes.

**K6. "Drop the ct from the root-step info." Is it still secure?**
In practice SS still differs per ciphertext for honest keys. But we'd lose the guarantee that the key is
bound to the exact ciphertext, which is the protection against ML-KEM's weak binding with malicious keys.
The test that checks ct binding would fail.


---

# Part 10: The demo website

The website exists for one purpose: to **show** the project in the viva, as problem → solution →
proof. It adds no cryptography. Everything it displays comes from the protocol code described in
Parts 6 and 7.

## 10.1 The pieces

```
 Browser (user A) ──► device-a  (port 8081, holds ONLY user A's keys) ─┐
 Browser (user B) ──► device-b  (port 8082, holds ONLY user B's keys) ─┼─► network tap ──► relay server
 Browser (presenter) ──► attacker console (port 8080) ─────────────────┘   (in the console)
```

| File | Job |
|---|---|
| `ui/device_core.py` | One "phone": log in, send, check the mailbox, automatic replies, retroactive badges |
| `ui/device_app.py` | The device's web routes, plus a background task that checks the mailbox every second |
| `ui/protected_state.py` | The device's state file, encrypted under the user's password |
| `ui/inspector.py` | Turns protocol results into the readable steps of the "Under the hood" drawer |
| `ui/attacker_app.py` | The quantum attacker console: tap, Run Shor, attack lab, evidence |
| `simulator/harvest.py` | Records a conversation and attacks single messages for "Run Shor" |
| `ui/static/` | The pages: plain HTML, CSS and JavaScript, no framework |

**Design rules:**
- All cryptography stays in Python. The browser only displays.
- The protocol code is unchanged. The website reads what the protocol already returns.
- The browser never receives a secret. Derived keys appear only as 8-character fingerprints (the start
  of their SHA-256 hash). A test scans every page response for every private key and derived key.
- Each device holds only its own user's keys, like a real phone.

## 10.2 Logging in: the password-protected state file

Signal has no passwords: your identity is the keys on your device. Here the password protects those
keys at rest.

1. **scrypt** stretches the password into a 32-byte key (N = 2^15, r = 8, p = 1, about 32 MB of memory
   per guess). This makes every guess an attacker makes on a stolen file slow and memory-hungry.
2. **AES-256-GCM** encrypts the whole state with that key. The associated data contains a label and the
   username, so one user's file can't be passed off as another's.
3. **A wrong password** makes the GCM tag check fail. No password is ever stored or compared.
4. The key is derived once at login and kept in memory. Each save uses a fresh random nonce, so the same
   (key, nonce) pair is never reused.

This removes the earlier limitation that private keys were stored unencrypted.

## 10.3 The "Under the hood" drawer

`ui/inspector.py` turns what the protocol returns into numbered steps:

| Tab | Where the information comes from |
|---|---|
| Handshake | Alice: her new session's prefix (prekey IDs, CT1, CT2) and T. Bob: the prefix of the first message he received |
| Ratchet | The header of every message that starts a new chain (ML-KEM ciphertext, CT3, header size) and the device's root-key fingerprint |
| Confirmation | Headers carrying CT3 or the tag, and every change of session status |
| Safety | The safety number, and a QR code (drawn by the `segno` library) of both full fingerprints |

**Matching values across two screens:** T is a hash of public values, so it can be shown in full; both
devices show the same T. The confirmation key K_conf is secret, so only its fingerprint is shown; both
devices show the same fingerprint. That proves both derived the same SK and SS3.

**Step mode** reveals the steps one at a time, so you can narrate. The protocol itself runs instantly:
step mode is presentation only.

## 10.4 The network tap and "Run Shor"

The devices use the console's `/relay` address as their server. The tap forwards every request
unchanged and records what passes: sender, recipient, size and ciphertext. A real network attacker also
sees registration replies, so the tap learns which account token belongs to which user. This is exactly
the threat model (the attacker controls the network), and the relay server needed no change.

**Run Shor is a simulation, and say so.** The oracle can only "recover" keys it recorded while they were
created, inside the simulation. It cannot break your real devices' keys. So "Run Shor" records a typed
conversation twice (classical and PQ-Signal) with the oracle on, then attacks single messages:
- **Classical:** the oracle gives Bob's private keys from his bundle, so SK is recomputed and every
  message is read.
- **PQ-Signal:** the same classical keys fall, but SK also needs SS1 and SS2, so nothing is read.

## 10.5 The live impersonation

1. The console creates a **simulated victim, Dave**, whose keys are recorded by the oracle.
2. It builds an impostor from Dave's **public** identity: his X25519 and Ed25519 private keys come from
   the oracle; for ML-DSA and ML-KEM it must use its own keys.
3. It sends a forged first message as Dave to a **real** device (for example, Bob's).
4. Bob's device shows it as **UNVERIFIED** and automatically replies with CT3.
5. The impostor fails to read that reply: it would need SS3, and so Dave's real ML-KEM key.
6. "Skip 24 h" on Bob's device moves its clock forward. The session becomes **TIMED_OUT** and shows the
   impersonation warning.

## 10.6 Two engineering details worth knowing

- **The oracle has a lock.** It works by temporarily replacing two module functions process-wide. When
  the console ran a PQ-off and a PQ-on attack at the same moment, one recording undid the other's
  replacement. A lock now lets only one recording run at a time.
- **Automatic replies need the other device online.** Devices check the mailbox every second, so
  confirmation normally completes within about two seconds. To *show* the UNVERIFIED state, log Alice
  out right after she sends. Her confirmation is sent the moment she logs back in, and Bob's earlier
  message flips to verified.

## 10.7 The viva storyboard (about 7 minutes)

1. **The problem.** Console → Run Shor → Record. Press Run Shor on a classical message: it decrypts.
   Press it on a PQ-Signal message: blocked.
2. **The solution.** Put two device windows side by side (log in as alice and bob).
   - Alice sends a message, then logs out.
   - Bob sees it **UNVERIFIED**; open his drawer (step mode on) and walk through the handshake.
   - Alice logs back in: the confirmation arrives, Bob's banner turns green and the message flips to
     verified.
   - Compare T and K_conf in both drawers.
3. **The ratchet.** Chat a few turns and watch the Ratchet tab and the console's network tab (ciphertext
   only).
4. **The proof.** Console → Attack lab → Run all (red on the left, green or amber on the right). Then the
   live impersonation against Bob's device and Skip 24 h. Finish on the Evidence tab.

## 10.8 Viva questions about the website

**L1. Does the website weaken the protocol?**
No. It adds no cryptography and changes no protocol code. Devices call the same session functions as
the CLI, and the browser receives no secret (a test scans every response for every key).

**L2. Why is the password stretched with scrypt rather than hashed once?**
Someone who copies the state file can guess passwords offline. scrypt makes each guess cost real time
and memory, so guessing is slow even on special hardware.

**L3. How is a wrong password detected without storing the password?**
The derived key won't decrypt: AES-GCM's tag check fails.

**L4. Why bind the username into the associated data?**
So an attacker can't swap one user's encrypted file for another's without decryption failing.

**L5. How can two screens show "the same key" without showing a key?**
Both show T (a hash of public values) and the fingerprint of K_conf. Equal fingerprints mean equal keys,
and a fingerprint is useless to an attacker.

**L6. Is "Run Shor" really breaking anything?**
It's a model. The oracle returns private keys it recorded at creation time, which is the power Shor
would give. The point is which keys it *cannot* give: ML-KEM's.

**L7. Why is the live impersonation victim a simulated user?**
The oracle can only know keys created inside the simulation; it cannot break your real devices' keys.
The target, however, is a real device running the real protocol.

**L8. Why did the oracle need a lock?**
It replaces two functions for the whole process while recording. Two simultaneous recordings undid each
other, so they now take turns.

**L9. Why does the device check its mailbox instead of using the WebSocket?**
It keeps the network tap simple: it only has to forward ordinary HTTP requests. The CLI's `chat`
command still uses the WebSocket.
