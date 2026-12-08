# Interface contracts

The agreed signatures of every module. They were written before the implementation, and are updated
here whenever a signature changes (the changes are listed at the end).

Conventions:
- Every key, secret, ciphertext and hash is `bytes`.
- Failures raise an exception from `pqsignal/errors.py`; nothing returns `None` to mean "failed".
- `now` is a Unix timestamp (`float`) passed in by the caller, so tests and the simulator control time.

## pqsignal/primitives

**liboqs_loader.py.** Exposes `oqs`, loaded only from the pinned liboqs build. It raises `ImportError`
instead of letting liboqs-python download and compile code.

**dh.py.** `X25519KeyPair(private_key, public_key)`.
- `generate_x25519_keypair() -> X25519KeyPair`
- `x25519_keypair_from_private(private_key) -> X25519KeyPair`
- `x25519_shared_secret(private_key, peer_public_key) -> bytes` (raises `InvalidKeyError` on a wrong size
  or an all-zero result)

**sig.py.** `Ed25519KeyPair`, `MlDsaKeyPair`, `HybridSigningPublicKey`, `HybridSigningKeyPair`,
`HybridSignature`.
- `generate_ed25519_keypair()`, `ed25519_keypair_from_private(private_key)`
- `ed25519_sign(private_key, message) -> bytes`
- `ed25519_verify(public_key, message, signature) -> None`
- `generate_ml_dsa_87_keypair()`
- `ml_dsa_87_sign(private_key, message, context=b"") -> bytes`
- `ml_dsa_87_verify(public_key, message, signature, context=b"") -> None`
- `generate_hybrid_signing_keypair()`
- `hybrid_sign(keypair, message) -> HybridSignature`
- `hybrid_verify(public_key, message, signature) -> None` (**both** halves must verify)

**kem.py.** `MlKemParameters` (with the instances `ML_KEM_768` and `ML_KEM_1024`), `MlKemKeyPair`,
`MlKemEncapsulation`.
- `generate_ml_kem_keypair(params)`
- `generate_ml_kem_keypair_from_seed(params, seed)` (for official vectors only)
- `validate_encapsulation_key(params, encapsulation_key) -> None` (the FIPS 203 modulus check)
- `ml_kem_encapsulate(params, encapsulation_key) -> MlKemEncapsulation`
- `ml_kem_decapsulate(params, decapsulation_key, ciphertext) -> bytes`

**kdf.py.**
- `hkdf_extract(salt, ikm, hash_name="sha512")`, `hkdf_expand(prk, info, length, hash_name="sha512")`
- `hkdf_sha512(salt, ikm, info, length)`
- `hmac_sha512(key, data)`, `sha512(data)`, `sha256(data)`

**aead.py.**
- `aes_256_gcm_encrypt(key, nonce, plaintext, associated_data) -> bytes`
- `aes_256_gcm_decrypt(key, nonce, ciphertext, associated_data) -> bytes` (raises `DecryptionError`)

## pqsignal

**encoding.py.**
- `encode_fields(fields)`, `decode_fields(data, expected_count)`
- `encode_uint32(value)`, `decode_uint32(data)`
- `require_length(data, expected_length, what)`, `require_optional_length(...)`

**keys.py.**
- Public data: `IdentityPublicKeys`, `SignedPrekeyPublic`, `OneTimePrekeyPublic`, `PqPrekeyPublic`,
  `PrekeyBundle`, `VerifiedBundle`.
- Private data: `IdentityKeyPair`, `SignedPrekey`, `OneTimePrekey`, `PqPrekey`, `LastResortEntry`,
  `PrekeyStore`.
- Generation: `generate_identity(user_id)`, `generate_signed_prekey(identity, key_id, now)`,
  `generate_one_time_prekeys(start_id, count)`, `generate_pq_last_resort_prekey(identity, key_id, now)`,
  `generate_pq_one_time_prekeys(identity, start_id, count, now)`.
- Signatures: `build_prekey_signature_message(signing_public_key, key_type, key_id, prekey_public)`,
  `sign_prekey(...)`, `verify_prekey_signature(...)`.
- `verify_bundle(bundle) -> VerifiedBundle` (raises `SignatureError`, `DowngradeError` or
  `InvalidKeyError`).
- The store:
  - `new_prekey_store(identity, now, one_time_count, pq_one_time_count)`
  - `add_one_time_prekeys(store, identity, count, pq_count, now)`
  - `current_signed_prekey(store)`, `current_last_resort_prekey(store)`
  - `find_signed_prekey`, `find_one_time_prekey`, `find_pq_prekey(store, kind, key_id)`
  - `consume_one_time_prekeys(store, one_time_prekey_id, pq_prekey_kind, pq_prekey_id)`
  - `check_replay(store, pq_prekey_id, digest)`, `record_replay(store, pq_prekey_id, digest)`
  - `rotate_signed_prekeys(store, identity, now) -> bool`, `expire_old_signed_prekeys(store, now)`

**fingerprint.py.** `compute_fingerprint(identity)`, `format_safety_number(a, b)`,
`build_safety_qr_payload(a, b)`.

**messages.py.** `InitialPrefix`, `MessageHeader`, `RatchetMessage`, `InitialMessage`.
- `serialize_*` / `parse_*` for identities, the three prekey kinds, the prefix, the header, ratchet
  messages and wire messages
- `parse_bundle(identity, signed_prekey, one_time_prekey, pq_prekey)`
- `encode_plaintext(content_type, body)`, `parse_plaintext(data)`

**handshake.py.** `AliceHandshake`, `SelectedPrekeys`, `BobHandshake`.
- Shared: `compute_prefix_id(prefix_bytes)`,
  `build_transcript_hash(prefix, bob_identity, signed_prekey_public, one_time_prekey_public,
  pq_prekey_public)`, `derive_session_key(dh_outputs, pq_prekey_secret, identity_secret,
  transcript_hash)`, `compute_replay_digest(prefix)`.
- Alice: `compute_alice_dh_outputs`, `encapsulate_to_pq_prekey`, `encapsulate_to_bob_identity`,
  `start_handshake_as_alice(identity, bundle) -> AliceHandshake`.
- Bob: `select_prekeys_for_prefix`, `check_replay_for_prefix`, `compute_bob_dh_outputs`,
  `decapsulate_pq_prekey_secret`, `decapsulate_identity_secret`,
  `accept_handshake_as_bob(identity, store, prefix) -> BobHandshake`,
  `consume_prekeys_after_success(store, prefix)`.

**ratchet.py.** `Role`, `RatchetKeyPair(dh, kem)`, `RatchetState`, `DecryptionResult`.
- Root steps:
  - `root_step_alice_first(session_key, dh_output, transcript_hash)`
  - `root_step(root_key, dh_output, kem_secret, transcript_hash, kem_ciphertext)`
  - `root_step_bob_first(root_key, dh_output, kem_secret, identity_secret, transcript_hash,
    kem_ciphertext, identity_ciphertext, alice_identity_kem_public)`
- Keys and data: `chain_step(chain_key)`, `derive_message_key_and_nonce(message_key)`,
  `build_associated_data(transcript_hash, header)`.
- Starting: `generate_ratchet_keypair()`,
  `init_ratchet_as_alice(session_key, transcript_hash, bob_signed_prekey_public, alice_identity_kem)`,
  `init_ratchet_as_bob(session_key, transcript_hash, signed_prekey, alice_identity_kem_public)`.
- Steps: `perform_receiving_step`, `receive_bob_first_chain`, `perform_sending_step`,
  `send_bob_first_chain`, `skip_message_keys`.
- `encrypt_message(state, plaintext, confirmation_tag=None)` (advances `state`)
- `decrypt_message(state, message) -> DecryptionResult` (never modifies `state`)

**session.py.** `SessionStatus`, `ReceivedMessage`, `Session`, `SessionStore`, `ReceiveResult`.
- Tags: `compute_confirmation_tag(confirmation_key, transcript_hash, identity_ciphertext)`,
  `verify_confirmation_tag(ratchet, tag)`.
- Sessions: `select_active_session(store, peer_id)`, `mark_retroactively_verified(session)`,
  `check_confirmation_timeout(session, now)`, `check_all_confirmation_timeouts(store, now)`.
- Starting: `start_session_as_alice(store, identity, bundle, now)`.
- Sending: `encrypt_for_session(session, content_type, body)`,
  `encrypt_for_peer(store, peer_id, content_type, body)`.
- Receiving: `accept_initial_message_as_bob(...)`, `apply_confirmation_rules(store, session, result)`,
  `receive_message(store, identity, prekey_store, sender_id, data, now) -> ReceiveResult`.

## server

**store.py.** `ServerStore(database_path)`, with:
- accounts: `register_user`, `authenticate`, `user_exists`
- prekeys: `add_one_time_prekeys`, `replace_signed_prekeys`, `count_prekeys`, `pop_bundle`
- mailbox: `queue_message`, `pending_messages`, `delete_messages`

**app.py.** `create_app(database_path)`; `create_default_app()` (the uvicorn factory).

Endpoints: `POST /register`, `POST /prekeys`, `PUT /signed-prekeys`, `GET /prekeys/count`,
`GET /bundle/{user}`, `POST /messages`, `GET /messages`, `POST /messages/ack`, `WS /ws`.

## client

**storage.py.** `save_state(value, path)`, `load_state(path, cls)`, plus the converters
`to_json_value` / `from_json_value`.

**net.py.** `ServerClient(base_url, token=None, http_client=None)`, with:
- `register`, `upload_one_time_prekeys`, `replace_signed_prekeys`, `count_prekeys`, `fetch_bundle`
- `send_message`, `fetch_inbox`, `acknowledge`
- `live_connection()`, which yields a `LiveConnection` with `send`, `acknowledge` and `receive`

**messenger.py.** `Account`, `IncomingEvent`.
- `create_account`, `refill_prekeys`, `rotate_prekeys_if_due`, `maintain`
- `remember_identity`, `ensure_session`, `send_text`
- `process_incoming`, `check_inbox`

**cli.py.** One `command_*` function per command, plus `main(argv)`. **demo.py** has `run_demo(server_url)`.

## simulator

- **oracle.py.** `QuantumOracle` with `recover_x25519_keypair` and `recover_ed25519_keypair`, plus
  `recording_classical_keys()`.
- **classical_variant.py.** The frozen classical X3DH and Double Ratchet.
- **follower.py.** `PqFollower` and `ClassicalFollower`, each with `observe(sender, receiver, data)`.
- **attacks.py.** `run_<mode>_attack(pq_enabled) -> AttackResult` for `hndl`, `impersonate_bob`,
  `impersonate_alice`, `state_theft`, `replay` and `downgrade`, collected in `ATTACKS`.

## Changes from the first draft, and why

| Change | Reason |
|---|---|
| `check_and_record_replay` split into `check_replay` and `record_replay` | The check must happen before decryption, but the record only after it succeeds, so garbage cannot fill a replay table. |
| `RatchetKeyPair` gained a `kem` half; `root_step` gained `kem_secret` and `kem_ciphertext` | ML-KEM in every ratchet step. |
| `encrypt_for_session` added beside `encrypt_for_peer` | Bob's automatic reply must go on the *new* session, which is not always the active one. |
| `apply_confirmation_rules` takes the store | Confirming a session also makes it the peer's active session. |
| `storage.py` became `save_state` / `load_state` | One generic converter serves the whole account. |
| `ServerClient` takes an optional `http_client` | Tests run the client against the in-process server. |
| Server mailbox endpoints (`/messages`) added beside the WebSocket | The `send` and `inbox` commands work without a live connection. |
| Simulator: `follower.py` added | The passive eavesdropper needed by the harvest-now-decrypt-later and state-theft attacks. |
