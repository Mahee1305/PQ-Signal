"""The device's website: the chat screen for one user's "phone".

Run one per user, each with its own state folder:

    PQSIGNAL_SERVER_URL=http://127.0.0.1:8080/relay PQSIGNAL_STATE_DIR=ui_state/device_a \\
        uvicorn ui.device_app:create_default_app --factory --port 8081

The browser talks only to this app, and only receives display data. Every
request after login carries the session token as "Authorization: Bearer ...".
A background task checks the mailbox once a second, so automatic replies are
sent even when no browser is open.
"""

import asyncio
import contextlib
import logging
import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Annotated, Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from pqsignal.constants import DEFAULT_SERVER_URL, DEVICE_POLL_INTERVAL_SECONDS
from pqsignal.errors import PQSignalError
from ui.device_core import Device, DeviceError, NotLoggedInError
from ui.protected_state import StateFileMissingError, WrongPasswordError

STATIC_DIRECTORY = Path(__file__).parent / "static"
DEFAULT_STATE_DIRECTORY = "ui_state/device"
BEARER_PREFIX = "Bearer "
HTTP_BAD_REQUEST = 400
HTTP_UNAUTHORIZED = 401
HTTP_NOT_FOUND = 404
HTTP_BAD_GATEWAY = 502

logger = logging.getLogger(__name__)


class Credentials(BaseModel):
    """A username and password from the login form."""

    username: str
    password: str


class NewChat(BaseModel):
    """A contact to start chatting with."""

    peer: str


class OutgoingText(BaseModel):
    """A message typed by the user."""

    text: str


async def poll_forever(device: Device) -> None:
    """Check the mailbox about once a second, for as long as the app runs."""
    while True:
        await asyncio.sleep(DEVICE_POLL_INTERVAL_SECONDS)
        try:
            await asyncio.to_thread(device.poll)
        except (PQSignalError, httpx.HTTPError) as error:
            # The server may be briefly unreachable; try again next second.
            logger.warning("mailbox check failed: %s", error)


def create_app(device: Device, background_polling: bool = True) -> FastAPI:
    """Build the device website around one Device."""

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(poll_forever(device)) if background_polling else None
        yield
        if task is not None:
            task.cancel()

    app = FastAPI(title="PQ-Signal device", lifespan=lifespan)
    app.state.device = device
    app.mount("/static", StaticFiles(directory=STATIC_DIRECTORY), name="static")

    def session_token(authorization: Annotated[str, Header()] = "") -> str:
        """The session token from 'Authorization: Bearer <token>'."""
        if not authorization.startswith(BEARER_PREFIX):
            raise HTTPException(HTTP_UNAUTHORIZED, "please log in")
        return authorization.removeprefix(BEARER_PREFIX)

    Token = Annotated[str, Depends(session_token)]  # noqa: N806

    def run(action: Any, *arguments: Any) -> Any:
        """Call the device and turn its errors into HTTP errors with readable messages."""
        try:
            return action(*arguments)
        except NotLoggedInError as error:
            raise HTTPException(HTTP_UNAUTHORIZED, str(error)) from error
        except (WrongPasswordError, StateFileMissingError) as error:
            raise HTTPException(HTTP_UNAUTHORIZED, "wrong username or password") from error
        except DeviceError as error:
            raise HTTPException(HTTP_BAD_REQUEST, str(error)) from error
        except PQSignalError as error:
            raise HTTPException(HTTP_BAD_GATEWAY, str(error)) from error

    @app.get("/")
    def page() -> FileResponse:
        """The single-page chat app."""
        return FileResponse(STATIC_DIRECTORY / "device.html")

    @app.post("/api/register")
    def register(credentials: Credentials) -> dict[str, str]:
        token = run(device.register, credentials.username, credentials.password)
        return {"token": token, "username": credentials.username}

    @app.post("/api/login")
    def login(credentials: Credentials) -> dict[str, str]:
        token = run(device.login, credentials.username, credentials.password)
        return {"token": token, "username": credentials.username}

    @app.post("/api/logout")
    def logout(token: Token) -> None:
        run(device.logout, token)

    @app.get("/api/me")
    def me(token: Token) -> dict[str, str]:
        return {"username": run(device.username, token)}

    @app.get("/api/contacts")
    def contacts(token: Token) -> list[dict[str, Any]]:
        return list(run(device.contacts, token))

    @app.post("/api/contacts")
    def start_chat(chat: NewChat, token: Token) -> None:
        run(device.start_chat, token, chat.peer.strip().lower())

    @app.get("/api/chats/{peer}")
    def chat(peer: str, token: Token) -> dict[str, Any]:
        return dict(run(device.chat, token, peer))

    @app.post("/api/chats/{peer}")
    def send(peer: str, message: OutgoingText, token: Token) -> None:
        if not message.text.strip():
            raise HTTPException(HTTP_BAD_REQUEST, "empty message")
        run(device.send, token, peer, message.text)

    @app.get("/api/safety/{peer}")
    def safety(peer: str, token: Token) -> dict[str, str]:
        return dict(run(device.safety, token, peer))

    @app.post("/api/demo/skip-day")
    def skip_day(token: Token) -> None:
        run(device.skip_day, token)

    return app


def create_default_app() -> FastAPI:
    """Factory for uvicorn: settings come from environment variables."""
    device = Device(
        state_directory=Path(os.environ.get("PQSIGNAL_STATE_DIR", DEFAULT_STATE_DIRECTORY)),
        server_url=os.environ.get("PQSIGNAL_SERVER_URL", DEFAULT_SERVER_URL),
    )
    return create_app(device)
