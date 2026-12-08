"""Load liboqs-python safely, from our own pinned build of liboqs.

liboqs-python is a thin Python layer over liboqs, a C library. If it cannot
find liboqs, it silently downloads the C source from the internet and
compiles it while being imported. Downloading and building cryptographic
code during an import is a supply-chain risk, so this module makes sure that
never happens: it points liboqs-python at our pinned build and fails loudly
if no build is found.
"""

import logging
import os
from pathlib import Path

# The project's own build of liboqs (made by `make liboqs`). Docker images
# set OQS_INSTALL_PATH to their own location instead.
PROJECT_LIBOQS_DIRECTORY = Path(__file__).resolve().parents[2] / ".liboqs"
LIBRARY_SUBDIRECTORIES = ("lib", "lib64")


class _HideInformationalMessages(logging.Filter):
    """Drop liboqs-python's informational log lines.

    liboqs-python prints an informational line to standard output on import,
    which would otherwise appear in the middle of our command-line output.
    Warnings and errors still get through.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        return record.levelno >= logging.WARNING


def _choose_liboqs_directory() -> Path:
    """Return the liboqs install directory to use, or raise ImportError."""
    # An explicit setting always wins (this is what Docker uses).
    if "OQS_INSTALL_PATH" not in os.environ and PROJECT_LIBOQS_DIRECTORY.is_dir():
        os.environ["OQS_INSTALL_PATH"] = str(PROJECT_LIBOQS_DIRECTORY)

    install_directory = Path(os.environ.get("OQS_INSTALL_PATH", PROJECT_LIBOQS_DIRECTORY))
    for subdirectory in LIBRARY_SUBDIRECTORIES:
        if any((install_directory / subdirectory).glob("liboqs.*")):
            return install_directory

    # Refuse to continue: importing liboqs-python now would trigger its
    # automatic download-and-build.
    raise ImportError(
        f"liboqs was not found in {install_directory}. Build it with `make liboqs`, "
        "or set OQS_INSTALL_PATH to an existing liboqs installation."
    )


_choose_liboqs_directory()
logging.getLogger("oqs.oqs").addFilter(_HideInformationalMessages())

import oqs  # noqa: E402  (must come after the checks above)

__all__ = ["oqs"]
