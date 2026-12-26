"""Signatures that show a backup was made by this server and not changed since.

The key never goes to the storage, so whoever can write there still can't make a backup this program will restore.
The person writes the key down as a "recovery key", to use it on a replacement server.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Iterable

from .errors import BackupError

KEY_BYTES = 16
CHECK_BYTES = 4  # brings the text to 32 letters, and catches typing mistakes


def new_key() -> bytes:
    return secrets.token_bytes(KEY_BYTES)


def _check(key: bytes) -> bytes:
    return hashlib.sha256(b"second-wind recovery key" + key).digest()[:CHECK_BYTES]


def key_text(key: bytes) -> str:
    """The key as people write it down: eight groups of four letters and digits."""
    text = base64.b32encode(key + _check(key)).decode()
    return "-".join(text[i : i + 4] for i in range(0, len(text), 4))


def parse_key(text: str) -> bytes:
    """Read a recovery key back, however it was spaced. Raises BackupError if it was mistyped."""
    # Base32 has no 0, 1 or 8, so these can only be misread letters.
    letters = re.sub(r"[\s-]", "", text).upper().translate(str.maketrans("018", "OIB"))
    try:
        raw = base64.b32decode(letters)
    except ValueError:
        raw = b""
    key, check = raw[:KEY_BYTES], raw[KEY_BYTES:]
    if len(raw) != KEY_BYTES + CHECK_BYTES or not hmac.compare_digest(check, _check(key)):
        raise BackupError("That is not a complete recovery key. Check it for typing mistakes")
    return key


def key_hash(key: bytes) -> str:
    """Recognizes a key without keeping it."""
    return hashlib.sha256(b"second-wind retired key" + key).hexdigest()


def _payload(summary: dict, chunk_size: int) -> bytes:
    """What a signature covers: the whole summary, and through its map checksum every block.

    The block size is stored elsewhere on the storage, but decides how the blocks are put together.
    """
    signed = {k: v for k, v in summary.items() if k != "signature"}
    return json.dumps(["second-wind backup", chunk_size, signed], sort_keys=True, separators=(",", ":")).encode()


class Signer:
    """Signs with the first key and accepts signatures of any of them.

    `accepted` holds fingerprints of backups without a valid signature that the person chose to trust anyway.
    """

    def __init__(self, keys: Iterable[bytes], accepted: Iterable[str] = ()):
        self.keys = list(keys)
        self.accepted = frozenset(accepted)

    def sign(self, summary: dict, chunk_size: int) -> str:
        return hmac.new(self.keys[0], _payload(summary, chunk_size), hashlib.sha256).hexdigest()

    def fingerprint(self, summary: dict, chunk_size: int) -> str:
        """Identifies exactly this content, so trust given to one backup can't be moved to another."""
        return hashlib.sha256(_payload(summary, chunk_size)).hexdigest()

    def trusts(self, summary: dict, chunk_size: int) -> bool:
        payload, signature = _payload(summary, chunk_size), summary.get("signature")
        if isinstance(signature, str) and signature.isascii():
            for key in self.keys:
                if hmac.compare_digest(hmac.new(key, payload, hashlib.sha256).hexdigest(), signature):
                    return True
        return hashlib.sha256(payload).hexdigest() in self.accepted
