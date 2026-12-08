"""Shared helpers for the demo-website tests: in-process servers, devices and secrets."""

import base64
from pathlib import Path

from fastapi.testclient import TestClient

from pqsignal.session import Session
from ui.device_core import Device, DeviceState

PASSWORD = "correct horse battery"


def make_device(directory: Path, relay: TestClient) -> Device:
    """A device that talks to the in-process relay (or tap) through `relay`."""
    return Device(directory, str(relay.base_url), http_client=relay)


def all_secrets(state: DeviceState) -> list[bytes]:
    """Every private key and derived secret a device holds."""
    account = state.account
    identity = account.identity
    secrets = [
        identity.dh.private_key,
        identity.signing.ed25519.private_key,
        identity.signing.ml_dsa.private_key,
        identity.kem.decapsulation_key,
    ]
    store = account.prekeys
    secrets += [prekey.keypair.private_key for prekey in store.signed_prekeys.values()]
    secrets += [prekey.keypair.private_key for prekey in store.one_time_prekeys.values()]
    secrets += [prekey.keypair.decapsulation_key for prekey in store.pq_one_time_prekeys.values()]
    secrets += [
        entry.prekey.keypair.decapsulation_key for entry in store.last_resort_prekeys.values()
    ]
    for sessions in account.sessions.sessions.values():
        for session in sessions.values():
            secrets += session_secrets(session)
    return [secret for secret in secrets if secret]


def session_secrets(session: Session) -> list[bytes]:
    """The secrets inside one session's ratchet state."""
    ratchet = session.ratchet
    values = [
        ratchet.root_key,
        ratchet.sending_chain_key,
        ratchet.receiving_chain_key,
        ratchet.confirmation_key,
        ratchet.identity_kem_decapsulation_key,
        ratchet.own_ratchet.dh.private_key,
        ratchet.own_ratchet.kem.decapsulation_key if ratchet.own_ratchet.kem else None,
    ]
    values += [key for key, _ in ratchet.skipped_message_keys.values()]
    return [value for value in values if value]


def assert_no_secret_in(text: str, secrets: list[bytes]) -> None:
    """Fail if any secret appears in `text` as hex or base64."""
    for secret in secrets:
        assert secret.hex() not in text
        assert base64.b64encode(secret).decode() not in text
