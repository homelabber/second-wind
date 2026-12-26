"""Backup repository format.

    repo.json                      marks an initialised repository
    lock.json                      held while a backup or prune is running
    chunks/ab/abcd...              zstd-compressed 4 MiB blocks, named by SHA-256 of their content
    maps/<vm id>/<backup id>.zst   the ordered chunk list of every disk
    backups/<vm id>/<backup id>.json   signed summary; written last, so its presence means "complete"

Identical blocks are stored once, so a second full backup only stores what changed.

The summary's signature covers the map's checksum, and the map holds the checksum of every block. So a valid
signature vouches for the whole backup. See signing.py.

In an encrypted repository (format 2) every file but repo.json and lock.json is encrypted, and blocks are named by a
keyed checksum, so the names don't give away known contents either. See sealing.py.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import socket
import threading
import time
import uuid
from collections import deque
from collections.abc import Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager, suppress
from datetime import UTC, datetime

import zstandard

from .errors import BackupError, Unreadable
from .sealing import SealedStorage, derive, lock_key, new_data_key, open_key
from .signing import Signer
from .storage import MAX_FILE

log = logging.getLogger(__name__)
FORMAT = 1
ENCRYPTED = 2  # the format of encrypted repositories; versions that can't read them refuse it
CHUNK_SIZE = 4 * 1024 * 1024
MAX_DISK = 2**50  # 1 PiB, far beyond what Nutanix allows
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}")
DIGEST = re.compile(r"[0-9a-f]{64}")


class CorruptChunk(BackupError):
    """A stored block is missing or no longer matches its checksum."""

    def __init__(self, digest: str, reason: str):
        super().__init__(f"chunk {digest} is damaged: {reason}")
        self.digest = digest


def parse_json(data: bytes):
    """json.loads for files others may have written. Raises only ValueError, also for absurdly deep nesting."""
    try:
        return json.loads(data)
    except RecursionError:
        raise ValueError("nested too deeply") from None


def check_summary(name: str, s) -> dict:
    """Refuse a summary this program can't have written.

    Whoever can write to the storage controls these values, and they end up in file names and sizes. Without
    this, an id like "../.." would make retention delete files outside the repository.
    """
    try:
        ok = (
            all(SAFE_ID.fullmatch(s[k]) for k in ("id", "vm_id"))
            and name == f"backups/{s['vm_id']}/{s['id']}.json"
            and all(isinstance(s[k], str) for k in ("vm_name", "consistency", "map_sha256"))
            and datetime.fromisoformat(s["created"]).tzinfo is not None
            and isinstance(s["vm"], dict)
            and type(s["written"]) is int
            and all(isinstance(w, str) for w in s["warnings"])
            and all(type(d[k]) is int and 0 <= d[k] <= MAX_DISK for d in s["disks"] for k in ("size", "disk_size"))
            and all(d["format"] in ("raw", "qcow2") and isinstance(d["address"]["busType"], str) for d in s["disks"])
        )
    except (KeyError, TypeError, ValueError, AttributeError):
        ok = False
    if not ok:
        raise BackupError(f"{name} is damaged or was not written by this program")
    return s


def chunk_name(digest: str) -> str:
    if not DIGEST.fullmatch(digest):  # never let stored data choose a path
        raise BackupError("a backup refers to a block with an invalid name")
    return f"chunks/{digest[:2]}/{digest}"


def rechunk(stream: Iterable[bytes], size: int) -> Iterator[bytes]:
    """Cut a stream into pieces of exactly `size` bytes; the last may be shorter."""
    buf = bytearray()
    for piece in stream:
        buf += piece
        while len(buf) >= size:
            yield bytes(buf[:size])
            del buf[:size]
    if buf:
        yield bytes(buf)


# Lock tokens this process holds. After a restart the old process id may be reused, even by us.
_held_locks: set[str] = set()


def _holder_is_gone(held: dict) -> bool:
    """Whether a lock was left by a crash on this machine. Locks of other machines are never judged."""
    if held.get("host") != socket.gethostname() or type(held.get("pid")) is not int:
        return False
    if held["pid"] == os.getpid():
        return held.get("token") not in _held_locks
    return not _pid_alive(held["pid"])


def _pid_alive(pid: int) -> bool:
    """Signal 0 only asks whether the process exists."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    return True


class Repository:
    """Reads and writes backups on any storage. See the top of this file for the layout."""

    def __init__(self, storage, signer: Signer, workers: int = 8):
        self.storage = storage
        self.signer = signer
        self.workers = workers
        self.chunk_size = CHUNK_SIZE
        self.id = ""
        self.data_key: bytes | None = None
        self._names: bytes | None = None
        self._known: set[str] | None = None
        self._writing: dict[str, Future] = {}
        self._mutex = threading.Lock()
        self._listing = threading.Lock()

    @classmethod
    def init(cls, storage, recovery_key: bytes | None = None) -> None:
        """Start a new, empty repository. With a recovery key it is encrypted."""
        meta = {"format": FORMAT, "chunk_size": CHUNK_SIZE, "id": str(uuid.uuid4())}
        if recovery_key:
            meta |= {"format": ENCRYPTED, "key": lock_key(new_data_key(), recovery_key)}
        if not storage.create("repo.json", json.dumps(meta).encode()):
            raise BackupError(f"{storage} is already a backup repository")

    @staticmethod
    def meta(storage) -> dict:
        """What the repository says about itself. Not signed: decides nothing that matters for safety by itself."""
        try:
            meta = parse_json(storage.read("repo.json"))
        except FileNotFoundError:
            # This is also what catches an unmounted share, before we fill the local disk.
            raise BackupError(
                f"{storage} holds no backup repository. Check the location, or create a new repository there."
            ) from None
        except ValueError as e:
            raise BackupError(f"{storage}: repo.json is damaged") from e
        if not isinstance(meta, dict) or meta.get("format") not in (FORMAT, ENCRYPTED):
            raise BackupError(f"{storage} was made by a version of this program that this one doesn't understand")
        if type(meta.get("chunk_size")) is not int or not 1024 <= meta["chunk_size"] <= 2**26:
            raise BackupError(f"{storage}: repo.json is damaged")
        return meta

    @classmethod
    def open(cls, storage, signer: Signer, workers: int = 8, data_key: bytes | None = None) -> Repository:
        """Open an existing repository.

        Our own record of the key decides whether it is encrypted, not the storage. Otherwise someone who can write
        there could make us store new backups in the clear.
        """
        meta = cls.meta(storage)
        if data_key and meta["format"] != ENCRYPTED:
            raise BackupError(
                f"{storage} should be encrypted, but its repo.json was replaced. Nothing was read or written"
            )
        if not data_key and meta["format"] == ENCRYPTED:
            data_key = open_key(meta.get("key"), signer.keys)
            if not data_key:
                raise BackupError(f"{storage} is encrypted. Edit it under Settings and enter its recovery key")
        repo = cls(storage, signer, workers)
        repo.chunk_size = meta["chunk_size"]
        repo.id = str(meta.get("id", ""))
        if data_key:
            repo.data_key, repo._names = data_key, derive(data_key, "names")
            repo.storage = SealedStorage(storage, data_key)
        return repo

    def digest(self, data: bytes) -> str:
        """The name of a block, which is also its checksum."""
        if self._names:
            return hmac.new(self._names, data, hashlib.sha256).hexdigest()
        return hashlib.sha256(data).hexdigest()

    def relock(self) -> bool:
        """Make sure that the current recovery key opens the key on the storage. Returns whether it didn't."""
        if not self.data_key:
            return False
        meta = self.meta(self.storage)
        if open_key(meta.get("key"), self.signer.keys[:1]) == self.data_key:
            return False
        meta["key"] = lock_key(self.data_key, self.signer.keys[0])
        self.storage.write("repo.json", json.dumps(meta).encode())
        return True

    # --- locking ---------------------------------------------------------

    @contextmanager
    def lock(self, purpose: str, progress=None):
        """Keep prune from deleting chunks that a running backup has just reused.

        With `progress`, wait while another activity of this server holds the lock; it can raise to give up.
        """
        mine = {
            "host": socket.gethostname(),
            "pid": os.getpid(),
            "purpose": purpose,
            "token": uuid.uuid4().hex,
            "since": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        data = json.dumps(mine).encode()
        _held_locks.add(mine["token"])
        try:
            while not self._take_lock(mine, data, wait=progress is not None):
                progress(step="Waiting for other work on this storage", done=0, total=0)
                time.sleep(1)
        except BaseException:
            _held_locks.discard(mine["token"])
            raise
        try:
            yield
        finally:
            _held_locks.discard(mine["token"])
            try:
                if parse_json(self.storage.read("lock.json")).get("token") == mine["token"]:
                    self.storage.delete("lock.json")
            except (FileNotFoundError, ValueError):
                pass

    def _take_lock(self, mine: dict, data: bytes, wait: bool) -> bool:
        """Create the lock file, replacing one only if the run that made it has crashed.

        Returns False if another thread of ours has it and `wait` is on.
        """
        if not self.storage.create("lock.json", data):
            try:
                held = parse_json(self.storage.read("lock.json"))
            except (FileNotFoundError, ValueError):
                held = {}
            if not isinstance(held, dict):
                held = {}
            if held.get("token") == mine["token"]:
                return True  # our own write succeeded, only the reply was lost
            if wait and held.get("token") in _held_locks:
                return False
            if _holder_is_gone(held):
                log.warning("Removing the lock of a crashed run (process %s)", held["pid"])
                self.storage.delete("lock.json")
                taken = self.storage.create("lock.json", data)
            else:
                taken = False
            if not taken:
                raise BackupError(
                    f"repository is locked by {held.get('purpose', 'another run')} on {held.get('host', '?')} "
                    f"since {held.get('since', '?')}. If that run is gone, unlock it under Settings."
                )
        return True

    def unlock(self) -> None:
        self.storage.delete("lock.json")

    # --- chunks ----------------------------------------------------------

    def _known_chunks(self) -> set[str]:
        with self._listing:  # several VMs may ask at once
            if self._known is None:
                log.info("Reading the list of stored blocks")
                self._known = {n.rsplit("/", 1)[1] for n in self.storage.list("chunks")}
            return self._known

    def store_chunk(self, data: bytes) -> tuple[str | None, int]:
        """Returns (digest, bytes written). All-zero chunks aren't stored; their digest is None.

        A block only counts as stored once it is. If another VM is just writing the same one, wait for that: if it
        fails, both backups must fail, or one of them would be missing a block.
        """
        if data.count(0) == len(data):
            return None, 0
        digest = self.digest(data)
        self._known_chunks()
        with self._mutex:
            if digest in self._known:
                return digest, 0
            other = self._writing.get(digest)
            if not other:
                mine = self._writing[digest] = Future()
        if other:
            other.result()
            return digest, 0
        try:
            packed = zstandard.ZstdCompressor(level=3).compress(data)
            self.storage.write(chunk_name(digest), packed)
        except BaseException as e:
            with self._mutex:
                del self._writing[digest]
            mine.set_exception(e)
            raise
        with self._mutex:
            self._known.add(digest)
            del self._writing[digest]
        mine.set_result(None)
        return digest, len(packed)

    def store_disk(self, stream: Iterable[bytes]) -> dict:
        """Store a disk image. Memory use is bounded by about 2 x workers x chunk size."""
        self._known_chunks()
        sha, size, written, chunks = hashlib.sha256(), 0, 0, []
        head = b""
        pending: deque = deque()

        def collect():
            nonlocal written
            digest, n = pending.popleft().result()
            chunks.append(digest)
            written += n

        with ThreadPoolExecutor(self.workers) as pool:
            for data in rechunk(stream, self.chunk_size):
                head = head or data[:80]
                sha.update(data)
                size += len(data)
                pending.append(pool.submit(self.store_chunk, data))
                if len(pending) >= self.workers * 2:
                    collect()
            while pending:
                collect()
        return {"size": size, "sha256": sha.hexdigest(), "written": written, "chunks": chunks, "head": head}

    def has_chunks(self, digests: Iterable[str | None]) -> bool:
        known = self._known_chunks()
        return all(d is None or d in known for d in digests)

    def store_blocks(self, chunks: list, blocks: Iterable[tuple[int, bytes]]) -> int:
        """Store single blocks of a disk and put them in its block list. Returns the bytes written."""
        self._known_chunks()
        written, pending = 0, deque()

        def collect():
            nonlocal written
            i, future = pending.popleft()
            chunks[i], n = future.result()
            written += n

        with ThreadPoolExecutor(self.workers) as pool:
            for i, data in blocks:
                pending.append((i, pool.submit(self.store_chunk, data)))
                if len(pending) >= self.workers * 2:
                    collect()
            while pending:
                collect()
        return written

    def read_chunk(self, digest: str | None, length: int) -> bytes:
        """Read one block and check it. Damaged data is never returned."""
        if digest is None:
            return bytes(length)
        try:
            packed = self.storage.read(chunk_name(digest), self._packed_limit())
        except FileNotFoundError:
            raise CorruptChunk(digest, "missing") from None
        except Unreadable as e:
            raise CorruptChunk(digest, str(e)) from e
        return self._unpack(digest, packed, length)

    def _packed_limit(self) -> int:
        """Compressing data that can't be compressed adds less than one percent."""
        return self.chunk_size + self.chunk_size // 64 + 1024

    def _unpack(self, digest: str, packed: bytes, length: int | None) -> bytes:
        """Decompress and check a block. Raises CorruptChunk."""
        try:
            # The size a file claims is allocated up front, whatever max_output_size says.
            if zstandard.frame_content_size(packed) > self.chunk_size:
                raise CorruptChunk(digest, "too large")
            data = zstandard.ZstdDecompressor().decompress(packed, max_output_size=self.chunk_size)
        except zstandard.ZstdError as e:
            raise CorruptChunk(digest, str(e)) from e
        if self.digest(data) != digest or (length is not None and len(data) != length):
            raise CorruptChunk(digest, "content does not match its checksum")
        return data

    def read_disk(self, disk: dict, start: int = 0, end: int | None = None) -> Iterator[bytes]:
        """Yield the bytes [start, end) of a disk, reading ahead in parallel."""
        cs, size = self.chunk_size, disk["size"]
        end = size if end is None else min(end, size)
        if start >= end:
            return
        pool = ThreadPoolExecutor(self.workers)
        pending: deque = deque()
        indexes = iter(range(start // cs, (end - 1) // cs + 1))
        try:
            while True:
                while len(pending) < self.workers and (i := next(indexes, None)) is not None:
                    length = min(cs, size - i * cs)
                    pending.append((i, pool.submit(self.read_chunk, disk["chunks"][i], length)))
                if not pending:
                    return
                i, future = pending.popleft()
                yield future.result()[max(0, start - i * cs) : end - i * cs]
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    # --- backups ---------------------------------------------------------

    def commit(self, summary: dict, chunk_lists: list[list]) -> None:
        """Make a backup official. The summary goes last: only then does the backup exist."""
        packed = zstandard.ZstdCompressor(level=3).compress(json.dumps(chunk_lists).encode())
        # Blocks that were there before must be locked for as long as this backup.
        self.storage.protect({chunk_name(c) for chunks in chunk_lists for c in chunks if c})
        key = f"{summary['vm_id']}/{summary['id']}"
        self.storage.write(f"maps/{key}.zst", packed)
        summary = summary | {
            "format": ENCRYPTED if self.data_key else FORMAT,
            "map_sha256": hashlib.sha256(packed).hexdigest(),
        }
        summary["signature"] = self.signer.sign(summary, self.chunk_size)
        self.storage.write(f"backups/{key}.json", json.dumps(summary, indent=1).encode())

    def backups(self, cache: dict[str, dict] | None = None, damaged: list[str] | None = None) -> list[dict]:
        """All complete backups, oldest first. Summaries never change, so a cache may be passed in.

        Each gets "trusted": whether its signature is valid, or the person accepted it. Never act on what an
        untrusted one says, except to leave its blocks alone.

        An unreadable summary raises, unless `damaged` is given: then it is described there and left out. Only do
        that for display. Clean-up must stop instead, or it would delete blocks the damaged backup still needs.
        """
        names = [n for n in self.storage.list("backups") if n.endswith(".json")]
        cache = {} if cache is None else cache
        for gone in cache.keys() - set(names):
            del cache[gone]
        new = [n for n in names if n not in cache]

        def read(name: str) -> bytes | Unreadable:
            try:
                return self.storage.read(name)
            except Unreadable as e:  # a problem of this file only; a lost connection must still stop everything
                return e

        with ThreadPoolExecutor(self.workers) as pool:
            for name, data in zip(new, pool.map(read, new), strict=True):
                try:
                    if isinstance(data, Unreadable):
                        raise data
                    cache[name] = check_summary(name, parse_json(data))
                except (BackupError, ValueError) as e:
                    if damaged is None:
                        raise BackupError(f"{name} is damaged") from e
                    damaged.append(f"{name} is damaged")
        found = [self._judged(cache[n]) for n in names if n in cache]
        return sorted(found, key=lambda b: (b["created"], b["id"]))

    def find(self, backup_id: str) -> dict:
        """Load one backup, with its block lists, by id. Everything that restores comes through here.

        Refuses a backup that isn't trusted. One that is wins over a forgery with the same id in another folder.
        """
        problem = f"no backup with id {backup_id}"
        for name in self.storage.list("backups"):
            if name.endswith(f"/{backup_id}.json"):
                try:
                    data = self.storage.read(name)
                except Unreadable as e:
                    problem = str(e)
                    continue
                try:
                    summary = self._judged(check_summary(name, parse_json(data)))
                except (BackupError, ValueError):
                    problem = f"{name} is damaged or was not written by this program"
                    continue
                if summary["trusted"]:
                    return self.load(summary)
                problem = "This backup is not signed by this server, so it could be forged. See the Backups page"
        raise BackupError(problem)

    def sign_again(self, b: dict) -> None:
        """Replace the signature of a trusted backup by one of the current key. Nothing else in it changes."""
        name = f"backups/{b['vm_id']}/{b['id']}.json"
        try:
            summary = check_summary(name, parse_json(self.storage.read(name)))
        except (FileNotFoundError, ValueError) as e:
            raise BackupError(f"{name} can't be read any more") from e
        # Sign only what was approved, not what may have taken its place since.
        if self.signer.fingerprint(summary, self.chunk_size) != b["fingerprint"]:
            raise BackupError(f"{name} was changed in the meantime")
        summary["signature"] = self.signer.sign(summary, self.chunk_size)
        self.storage.write(name, json.dumps(summary, indent=1).encode())

    def _judged(self, summary: dict) -> dict:
        """Add our own verdict, replacing anything the file claims about that."""
        return summary | {
            "trusted": self.signer.trusts(summary, self.chunk_size),
            "fingerprint": self.signer.fingerprint(summary, self.chunk_size),
        }

    def load(self, summary: dict) -> dict:
        """Attach the chunk lists to a summary's disks."""
        name = f"maps/{summary['vm_id']}/{summary['id']}.zst"
        counts = [-(-d["size"] // self.chunk_size) for d in summary["disks"]]
        limit = 4096 + 80 * sum(counts)  # an entry takes at most 68 bytes; stops a tiny file from filling the memory
        try:
            packed = self.storage.read(name, limit)
        except FileNotFoundError:
            raise BackupError(f"backup {summary['id']} is damaged: {name} is missing") from None
        if hashlib.sha256(packed).hexdigest() != summary["map_sha256"]:
            raise BackupError(f"backup {summary['id']} is damaged: {name} does not match its checksum")
        text = zstandard.ZstdDecompressor().stream_reader(packed).read(limit + 1)
        try:
            lists = parse_json(text) if len(text) <= limit else None
            valid = [len(c) for c in lists] == counts and all(
                c is None or DIGEST.fullmatch(c) for chunks in lists for c in chunks
            )
        except (TypeError, ValueError):
            valid = False
        if not valid:
            raise BackupError(f"backup {summary['id']} is damaged: {name} is not valid")
        return summary | {"disks": [d | {"chunks": c} for d, c in zip(summary["disks"], lists, strict=True)]}

    def verify(
        self, summaries: list[dict], remove_damaged: bool = False, progress=lambda **_: None
    ) -> tuple[int, dict[str, str], list[str]]:
        """Read and check every chunk. Returns (chunks checked, damaged chunks, damaged backup ids).

        Pass only trusted summaries: a forged one could make good blocks look damaged, and have them removed.
        """
        lengths: dict[str, int] = {}
        users: dict[str, set[str]] = {}
        bad_backups: set[str] = set()
        for s in summaries:
            try:
                disks = self.load(s)["disks"]
            except BackupError as e:
                log.error("%s", e)
                bad_backups.add(s["id"])
                continue
            for d in disks:
                for i, digest in enumerate(d["chunks"]):
                    if digest:
                        lengths[digest] = min(self.chunk_size, d["size"] - i * self.chunk_size)
                        users.setdefault(digest, set()).add(s["id"])

        damaged: dict[str, str] = {}

        def check(item):
            try:
                self.read_chunk(*item)
            except CorruptChunk as e:
                return e
            return None

        with ThreadPoolExecutor(self.workers) as pool:
            for n, problem in enumerate(self.bounded_map(pool, check, lengths.items()), 1):
                progress(done=n, total=len(lengths))
                if problem:
                    damaged[problem.digest] = str(problem)
                    bad_backups |= users[problem.digest]
                    if remove_damaged:
                        self.storage.delete(chunk_name(problem.digest))
        return len(lengths), damaged, sorted(bad_backups)

    def bounded_map(self, pool, fn, items) -> Iterator:
        """Like pool.map, but stops queueing work when the caller stops."""
        pending: deque = deque()
        for item in items:
            pending.append(pool.submit(fn, item))
            if len(pending) >= self.workers * 4:
                yield pending.popleft().result()
        while pending:
            yield pending.popleft().result()

    def forget(self, summary: dict) -> None:
        """Delete a backup. Its blocks stay until collect_garbage(). The summary goes first, so no half backup shows."""
        key = f"{summary['vm_id']}/{summary['id']}"
        self.storage.delete(f"backups/{key}.json")
        self.storage.delete(f"maps/{key}.zst")

    def recover(self, progress=lambda **_: None) -> tuple[int, int]:
        """Bring back files that were deleted or overwritten, from the versions a storage with locks keeps.

        Returns how many were brought back, and how many could not be. Only what passes the same checks as always is
        used. Backups that retention removed come back as well; the next run removes them again.
        """
        progress(step="Looking for deleted files", done=0, total=0)
        past = self.storage.history()
        summaries: dict[str, dict] = {}

        def good_summary(name: str, data: bytes) -> bool:
            s = self._judged(check_summary(name, parse_json(data)))
            if s["trusted"]:
                summaries[f"maps/{s['vm_id']}/{s['id']}.zst"] = s
            return s["trusted"]

        def good_map(name: str, data: bytes) -> bool:
            if name not in summaries:
                with suppress(FileNotFoundError):
                    of = name.replace("maps/", "backups/", 1).removesuffix(".zst") + ".json"
                    good_summary(of, self.storage.read(of))
            return name in summaries and hashlib.sha256(data).hexdigest() == summaries[name]["map_sha256"]

        def good_block(name: str, data: bytes) -> bool:
            return bool(self._unpack(name.rsplit("/", 1)[1], data, None))

        def best(name: str, good) -> tuple[bool, bytes | None]:
            """Whether the file is fine as it is, or else the newest version that is."""
            for version, current in sorted(past[name], key=lambda v: not v[1]):
                try:
                    data = self.storage.read(name, max(MAX_FILE, self._packed_limit()), version=version)
                    if good(name, data):
                        return current, None if current else data
                except (BackupError, ValueError, FileNotFoundError):
                    continue
            return False, None

        back = lost = done = 0
        writes: dict[str, bytes] = {}
        # Summaries are examined first, because they tell which maps are genuine, but written last.
        for top, good in (("backups/", good_summary), ("maps/", good_map), ("chunks/", good_block)):
            for name in sorted(n for n in past if n.startswith(top)):
                done += 1
                progress(step="Checking deleted files", done=done, total=len(past), unit="files")
                fine, data = best(name, good)
                if data is None:
                    lost += not fine
                elif top == "chunks/":
                    self.storage.write(name, data)
                    back += 1
                else:
                    writes[name] = data
        for name in sorted(writes, reverse=True):  # maps before backups
            self.storage.write(name, writes[name])
            back += 1
        self._known = None
        return back, lost

    def collect_garbage(self) -> int:
        """Delete chunks no backup uses. Any unreadable backup aborts this before a single delete."""
        used: set[str] = set()
        maps = set()
        for s in self.backups():
            maps.add(f"maps/{s['vm_id']}/{s['id']}.zst")
            for d in self.load(s)["disks"]:
                used.update(c for c in d["chunks"] if c)
        unused = [n for n in self.storage.list("chunks") if n.rsplit("/", 1)[1] not in used]
        unused += [n for n in self.storage.list("maps") if n not in maps]
        with ThreadPoolExecutor(self.workers) as pool:
            list(pool.map(self.storage.delete, unused))
        self.storage.delete_leftovers()
        self._known = None
        return len(unused)


def select_expired(backups: list[dict], retention: dict[str, int]) -> list[dict]:
    """Which of one VM's backups to delete. No retention means keep all; the newest is always kept."""
    if not any(retention.values()):
        return []
    newest_first = sorted(backups, key=lambda b: (b["created"], b["id"]), reverse=True)
    keep = {b["id"] for b in newest_first[: max(1, retention.get("last", 0))]}
    for rule, fmt in (("daily", "%Y-%m-%d"), ("weekly", "%G-%V"), ("monthly", "%Y-%m")):
        periods: dict[str, str] = {}
        for b in newest_first:
            periods.setdefault(datetime.fromisoformat(b["created"]).strftime(fmt), b["id"])
        keep.update(list(periods.values())[: retention.get(rule, 0)])
    return [b for b in backups if b["id"] not in keep]
