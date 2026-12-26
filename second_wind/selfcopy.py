"""Keeps an encrypted copy of this server's own settings next to the backups, to replace a lost server quickly.

The recovery key opens it. It contains the passwords for Nutanix, the storages and the mail server, so it is encrypted
even on a storage that isn't.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime

from .errors import BackupError, Unreadable
from .repository import parse_json
from .sealing import derive, seal, unseal

log = logging.getLogger(__name__)
FOLDER = "server"
KEEP = 10
# Not the password for these pages: whoever sets up the new server chooses one there.
SECTIONS = (
    "nutanix",
    "repositories",
    "jobs",
    "restore",
    "alerts",
    "appearance",
    "signing",
    "limits",
    "tests",
    "server",
    "sso",
)


def save(storage, server_id: str, host: str, settings: dict, key: bytes) -> bool:
    """Write a copy unless the newest one says the same. Returns whether one was written."""
    content = {k: settings[k] for k in SECTIONS}
    names = sorted(n for n in storage.list(f"{FOLDER}/{server_id}"))
    if names:
        try:
            if _open(storage, names[-1], [key])["settings"] == json.loads(json.dumps(content)):
                return False
        except BackupError:
            pass  # made with an earlier key, or damaged
    name = f"{FOLDER}/{server_id}/{datetime.now(UTC):%Y%m%dT%H%M%S%f}.bin"
    data = json.dumps({"version": 1, "host": host, "settings": content}).encode()
    storage.write(name, seal(derive(key, "server settings"), name, data))
    for old in names[: 1 - KEEP]:
        storage.delete(old)
    return True


def _open(storage, name: str, keys: list[bytes]) -> dict:
    data = storage.read(name)
    for key in keys:
        try:
            content = parse_json(unseal(derive(key, "server settings"), name, data))
        except (Unreadable, ValueError):
            continue
        if content.get("version") == 1:
            return content
    raise Unreadable(f"{name} can't be opened with this key")


def find(storage, key: bytes) -> dict:
    """The newest copy this key opens. Raises BackupError if there is none."""
    for name in sorted(storage.list(FOLDER), key=lambda n: n.rsplit("/", 1)[1], reverse=True):
        try:
            return _open(storage, name, [key]) | {"saved": name.rsplit("/", 1)[1][:15]}
        except (Unreadable, FileNotFoundError):
            continue
    raise BackupError("There is no copy of a server's settings here that this recovery key opens")
