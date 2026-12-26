"""Encryption of what goes to a storage.

Every encrypted storage has its own random key. It is kept in this server's settings and, locked with the recovery key,
in repo.json on the storage. So a replacement server only needs the recovery key.

The name of a file is part of what is authenticated. Someone who can write to the storage can delete files, but can't
read them, change them, or pass off one as another.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from collections.abc import Iterable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import Unreadable

KEY_BYTES = 32
MAGIC = b"SWE1"
NONCE = 12
OVERHEAD = len(MAGIC) + NONCE + 16
OPEN = ("repo.json", "lock.json")  # needed before there is a key, and without secrets


def new_data_key() -> bytes:
    return secrets.token_bytes(KEY_BYTES)


def derive(key: bytes, purpose: str) -> bytes:
    """A separate key per purpose, so that no two uses can affect each other."""
    return hmac.new(key, b"second-wind " + purpose.encode(), hashlib.sha256).digest()


def seal(key: bytes, name: str, data: bytes) -> bytes:
    """Encrypt data that belongs under this name. The key must come from derive()."""
    nonce = secrets.token_bytes(NONCE)
    return MAGIC + nonce + AESGCM(key).encrypt(nonce, data, name.encode())


def unseal(key: bytes, name: str, data: bytes) -> bytes:
    """Raises Unreadable unless this was sealed with the same key, under the same name."""
    if data[: len(MAGIC)] != MAGIC or len(data) < OVERHEAD:
        raise Unreadable(f"{name} is not encrypted, so it was not written by this program")
    start = len(MAGIC) + NONCE
    try:
        return AESGCM(key).decrypt(data[len(MAGIC) : start], data[start:], name.encode())
    except InvalidTag:
        raise Unreadable(f"{name} was changed or is damaged") from None


def lock_key(data_key: bytes, recovery_key: bytes) -> str:
    """The key of a storage in the form kept on it, which only the recovery key opens."""
    return base64.b64encode(seal(derive(recovery_key, "storage key"), "key", data_key)).decode()


def open_key(locked, recovery_keys: Iterable[bytes]) -> bytes | None:
    """The reverse of lock_key(), with the first recovery key that fits."""
    try:
        raw = base64.b64decode(locked, validate=True)
    except (TypeError, ValueError):
        return None
    for key in recovery_keys:
        try:
            found = unseal(derive(key, "storage key"), "key", raw)
        except Unreadable:
            continue
        return found if len(found) == KEY_BYTES else None
    return None


class SealedStorage:
    """Any storage, with everything on it encrypted."""

    def __init__(self, storage, data_key: bytes):
        self.raw, self._key = storage, derive(data_key, "contents")

    def __str__(self) -> str:
        return str(self.raw)

    def __getattr__(self, name: str):
        return getattr(self.raw, name)  # what doesn't touch contents, such as list and delete

    def open(self, name: str, data: bytes) -> bytes:
        return data if name in OPEN else unseal(self._key, name, data)

    def read(self, name: str, *limit: int, **version) -> bytes:
        return self.open(name, self.raw.read(name, *(n + OVERHEAD for n in limit), **version))

    def write(self, name: str, data: bytes) -> None:
        self.raw.write(name, data if name in OPEN else seal(self._key, name, data))
