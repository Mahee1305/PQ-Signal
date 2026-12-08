"""Saving and loading a user's state (keys and sessions) as a JSON file.

The state is made of nested dataclasses. Instead of writing a separate
converter for each one, this module walks a dataclass's fields and converts
each value according to its type hint:

    bytes      -> base64 text (bytes exist only in memory; JSON needs text)
    Enum       -> its value
    dict       -> a list of [key, value] pairs (keys may be bytes or tuples)
    set/tuple  -> a list
    dataclass  -> an object with one entry per field

We deliberately do not use pickle: loading a tampered pickle file can run
arbitrary code. JSON can only ever produce data.

Private keys are stored unencrypted on disk; the file is created readable
by its owner only. Encrypting it under a passphrase is listed as a known
limitation.
"""

import base64
import dataclasses
import json
import os
import types
import typing
from enum import Enum
from pathlib import Path
from typing import Any, TypeVar

STATE_FORMAT_VERSION = 1
OWNER_READ_WRITE_ONLY = 0o600

T = TypeVar("T")


class StateFileError(Exception):
    """The state file is missing, corrupted or from another format version."""


# ---------------------------------------------------------------------------
# Python value -> JSON value
# ---------------------------------------------------------------------------


def to_json_value(value: Any) -> Any:
    """Convert a value made of dataclasses, bytes, enums and collections into plain JSON."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            entry.name: to_json_value(getattr(value, entry.name))
            for entry in dataclasses.fields(value)
        }
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return [[to_json_value(key), to_json_value(item)] for key, item in value.items()]
    if isinstance(value, list | tuple | set | frozenset):
        return [to_json_value(item) for item in value]
    if value is None or isinstance(value, bool | int | float | str):
        return value
    raise TypeError(f"cannot store a value of type {type(value).__name__}")


# ---------------------------------------------------------------------------
# JSON value -> Python value, guided by the type hint
# ---------------------------------------------------------------------------


def from_json_value(data: Any, type_hint: Any) -> Any:
    """Rebuild a Python value of type `type_hint` from its JSON form."""
    origin = typing.get_origin(type_hint)
    arguments = typing.get_args(type_hint)

    # "X | None": None stays None, anything else is decoded as X.
    if origin in (types.UnionType, typing.Union):
        if data is None and type(None) in arguments:
            return None
        non_none = [argument for argument in arguments if argument is not type(None)]
        if len(non_none) != 1:
            raise StateFileError(f"unsupported union type {type_hint}")
        return from_json_value(data, non_none[0])

    if origin is dict:
        key_type, value_type = arguments
        return {
            from_json_value(key, key_type): from_json_value(item, value_type) for key, item in data
        }
    if origin is list:
        return [from_json_value(item, arguments[0]) for item in data]
    if origin is set:
        return {from_json_value(item, arguments[0]) for item in data}
    if origin is tuple:
        return tuple(
            from_json_value(item, hint) for item, hint in zip(data, arguments, strict=True)
        )

    if type_hint is bytes:
        return base64.b64decode(data, validate=True)
    if isinstance(type_hint, type) and issubclass(type_hint, Enum):
        return type_hint(data)
    if dataclasses.is_dataclass(type_hint) and isinstance(type_hint, type):
        return dataclass_from_json(data, type_hint)
    if type_hint is float and isinstance(data, int | float):
        return float(data)
    if type_hint in (bool, int, str) and isinstance(data, type_hint):
        return data
    raise StateFileError(f"cannot read {data!r} as {type_hint}")


def dataclass_from_json(data: dict[str, Any], cls: type[T]) -> T:
    """Rebuild a dataclass instance, field by field, using its type hints."""
    hints = typing.get_type_hints(cls)
    values = {
        entry.name: from_json_value(data[entry.name], hints[entry.name])
        for entry in dataclasses.fields(cls)  # type: ignore[arg-type]
    }
    return cls(**values)


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------


def save_state(value: Any, path: Path) -> None:
    """Write state to `path` atomically, readable by its owner only.

    Writing to a temporary file and renaming it means a crash mid-write can
    never leave a half-written state file behind.
    """
    document = {"format_version": STATE_FORMAT_VERSION, "state": to_json_value(value)}
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, OWNER_READ_WRITE_ONLY)
    with os.fdopen(descriptor, "w") as state_file:
        json.dump(document, state_file)
    temporary.replace(path)


def load_state(path: Path, cls: type[T]) -> T:
    """Read state of type `cls` from `path`. Raises StateFileError if it cannot."""
    try:
        document = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise StateFileError(f"cannot read state file {path}: {error}") from error
    if document.get("format_version") != STATE_FORMAT_VERSION:
        raise StateFileError("state file has an unknown format version")
    try:
        return dataclass_from_json(document["state"], cls)
    except (KeyError, TypeError, ValueError) as error:
        raise StateFileError(f"state file is corrupted: {error}") from error
