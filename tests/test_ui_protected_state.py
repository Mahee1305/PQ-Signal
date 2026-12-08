"""Tests for the password-encrypted device state."""

from pathlib import Path

import pytest

from client.messenger import Account
from tests.helpers import make_user
from ui.device_core import DeviceState
from ui.protected_state import (
    StateFileMissingError,
    WrongPasswordError,
    load_protected_state,
    new_state_key,
    save_protected_state,
)


def make_state() -> DeviceState:
    user = make_user("alice")
    account = Account("alice", "http://server", "token", user.identity, user.prekeys)
    return DeviceState(account=account)


def test_round_trip(tmp_path: Path) -> None:
    state = make_state()
    key = new_state_key("a good password")
    save_protected_state(state, tmp_path / "alice.state", "alice", key)
    loaded, loaded_key = load_protected_state(
        tmp_path / "alice.state", "alice", "a good password", DeviceState
    )
    assert loaded.account.identity == state.account.identity
    assert loaded_key.key == key.key


def test_wrong_password_rejected(tmp_path: Path) -> None:
    save_protected_state(
        make_state(), tmp_path / "a.state", "alice", new_state_key("right password")
    )
    with pytest.raises(WrongPasswordError):
        load_protected_state(tmp_path / "a.state", "alice", "wrong password", DeviceState)


def test_file_bound_to_username(tmp_path: Path) -> None:
    save_protected_state(
        make_state(), tmp_path / "a.state", "alice", new_state_key("right password")
    )
    with pytest.raises(WrongPasswordError):
        load_protected_state(tmp_path / "a.state", "mallory", "right password", DeviceState)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(StateFileMissingError):
        load_protected_state(tmp_path / "nobody.state", "nobody", "password", DeviceState)


def test_file_contains_no_raw_keys_and_is_private(tmp_path: Path) -> None:
    state = make_state()
    path = tmp_path / "a.state"
    save_protected_state(state, path, "alice", new_state_key("right password"))
    content = path.read_bytes()
    assert path.stat().st_mode & 0o777 == 0o600
    assert state.account.identity.dh.private_key.hex().encode() not in content
    assert b"right password" not in content


def test_tampered_file_rejected(tmp_path: Path) -> None:
    path = tmp_path / "a.state"
    save_protected_state(make_state(), path, "alice", new_state_key("right password"))
    text = path.read_text()
    position = text.index('"ciphertext": "') + len('"ciphertext": "') + 10
    flipped = "A" if text[position] != "A" else "B"
    path.write_text(text[:position] + flipped + text[position + 1 :])
    with pytest.raises(WrongPasswordError):
        load_protected_state(path, "alice", "right password", DeviceState)
