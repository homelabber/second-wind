"""Runs the code that looks inside backed-up disks in a process of its own.

Whoever controls a VM controls every byte of its disks. A crafted file system can make the libraries that read it run
forever or take all memory. In its own process that costs nothing but this one look: it has limits, and is ended when
it takes too long. It also gets no secrets and no storage. It asks this server for blocks of the one backup it is about.

Messages go through pipes, each a letter (J for JSON, B for bytes), a length and the content.
"""

from __future__ import annotations

import json
import logging
import os
import select
import struct
import subprocess
import sys
import threading
import time
import weakref
from collections.abc import Callable, Iterator
from contextlib import suppress
from pathlib import Path

from .errors import BackupError
from .files import Browser
from .repository import Repository

log = logging.getLogger(__name__)
SECONDS = 120  # of work for one answer, not counting the time this server takes to fetch blocks
ALTOGETHER = 900  # with that time, or a disk could keep us fetching blocks for days
MEMORY = 2**30
MAX_MESSAGE = 2**26
DOWNLOADS = 48  # under way in one process
HEAD = struct.Struct(">cI")
STUCK = "Reading inside this backup took too long or too much memory. Its disk may be damaged"


def _pack(message) -> bytes:
    kind, data = (b"B", message) if isinstance(message, bytes) else (b"J", json.dumps(message).encode())
    return HEAD.pack(kind, len(data)) + data


def _stop(process: subprocess.Popen) -> None:
    process.kill()
    for pipe in (process.stdin, process.stdout):
        with suppress(OSError):
            pipe.close()
    process.wait()


class Reader:
    """An opened backup: the same questions as Browser, answered by the other process. One at a time."""

    def __init__(self, repo: Repository, backup: dict):
        self.repo, self.disks = repo, backup["disks"]
        self.lock = threading.RLock()
        self._ended: list[int] = []  # downloads the other side can forget, told with the next question
        self._first = {
            "chunk_size": repo.chunk_size,
            "disks": [{k: d[k] for k in ("size", "disk_size", "format")} for d in self.disks],
        }
        here = str(Path(__file__).resolve().parent.parent)
        self.process = subprocess.Popen(  # noqa: S603 - a fixed command
            [sys.executable, "-c", "from second_wind.reader import main; main()"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            cwd="/",
            env={"PYTHONPATH": here, "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"},
        )
        # Ends the process once nobody uses it any more, a download included.
        weakref.finalize(self, _stop, self.process)

    @property
    def usable(self) -> bool:
        return self.process.poll() is None

    # --- questions

    def describe(self, check: Callable[[], None] = lambda: None) -> list[dict]:
        return self._ask({"do": "describe"}, check)

    def list(self, index: int, path: list[str], check: Callable[[], None] = lambda: None) -> list[dict]:
        return self._ask({"do": "list", "volume": index, "path": path}, check)

    def download(self, index: int, path: list[str]) -> tuple[str, int | None, Iterator[bytes]]:
        """Returns (file name, size if known, content), like Browser."""
        found = self._ask({"do": "download", "volume": index, "path": path})

        def pieces():
            try:
                while isinstance(piece := self._ask({"do": "next", "id": found["id"]}), bytes):
                    yield piece
            finally:
                self._ended.append(found["id"])  # not asked now: this may run in the middle of another answer

        return str(found["name"]), found["size"], pieces()

    # --- the conversation

    def _ask(self, question: dict, check: Callable[[], None] = lambda: None):
        """Send a question and fetch blocks for the other side until it answers. check() may raise to give up."""
        with self.lock:
            try:
                if self._first:
                    question, self._first = question | {"open": self._first}, None
                ended, self._ended = self._ended, []
                self._send(question | {"ended": ended})
                left, end = float(SECONDS), time.monotonic() + ALTOGETHER
                while True:
                    message, took = self._receive(left, check)
                    left -= took
                    if isinstance(message, dict) and "block" in message:
                        check()
                        if time.monotonic() > end:
                            raise BackupError(STUCK)
                        self._send(self._block(*message["block"]))
                        continue
                    if isinstance(message, bytes):
                        return message
                    for line in message.get("log", [])[:20]:
                        log.info("%s", str(line)[:300])
                    if "error" in message:
                        raise BackupError(str(message["error"])[:500])
                    return message["answer"]
            except (OSError, EOFError, ValueError, KeyError, TypeError) as e:
                self.process.kill()
                raise BackupError(STUCK) from e
            except BaseException as e:
                if not isinstance(e, BackupError) or str(e) == STUCK:
                    self.process.kill()  # in the middle of an answer, so nothing more can be asked
                raise

    def _block(self, disk: int, i: int):
        """A block of the backup, or why it can't be read."""
        if type(disk) is not int or type(i) is not int or not 0 <= disk < len(self.disks):
            raise ValueError("no such block")
        d, size = self.disks[disk], self.repo.chunk_size
        if not 0 <= i < len(d["chunks"]):
            raise ValueError("no such block")
        try:
            return self.repo.read_chunk(d["chunks"][i], min(size, d["size"] - i * size))
        except BackupError as e:
            return {"error": str(e)}
        except Exception as e:
            log.info("Cannot read a block: %s: %s", type(e).__name__, e)
            return {"error": "The storage can't be read"}

    def _send(self, message) -> None:
        data = memoryview(_pack(message))
        while data:
            data = data[self.process.stdin.write(data) :]

    def _receive(self, seconds: float, check) -> tuple[object, float]:
        """One message, and how long it took."""
        began = time.monotonic()

        def read(n: int) -> bytes:
            data = bytearray()
            poll = select.poll()
            poll.register(self.process.stdout, select.POLLIN | select.POLLHUP)
            while len(data) < n:
                check()
                if time.monotonic() - began > seconds:
                    raise BackupError(STUCK)
                if not poll.poll(500):
                    continue
                piece = self.process.stdout.read(min(n - len(data), 2**20))
                if not piece:
                    raise EOFError
                data += piece
            return bytes(data)

        kind, length = HEAD.unpack(read(HEAD.size))
        if length > MAX_MESSAGE:
            raise ValueError("too long")
        data = read(length)
        return data if kind == b"B" else json.loads(data), time.monotonic() - began


# --- the other process ---------------------------------------------------------


class _Blocks:
    """Stands in for the block list of a disk: says which block is meant, without knowing its checksum."""

    def __init__(self, disk: int, count: int):
        self.disk, self.count = disk, count

    def __getitem__(self, i: int) -> tuple[int, int]:
        if not 0 <= i < self.count:
            raise IndexError(i)
        return self.disk, i


class _Remote:
    """Stands in for the repository: every block comes from the server."""

    def __init__(self, chunk_size: int, incoming, outgoing):
        self.chunk_size, self.incoming, self.outgoing = chunk_size, incoming, outgoing

    def read_chunk(self, block: tuple[int, int], length: int) -> bytes:
        self.outgoing.write(_pack({"block": block}))
        self.outgoing.flush()
        data = _next(self.incoming)
        if isinstance(data, dict):
            raise BackupError(data["error"])
        return data


def _next(incoming):
    """The next message from the server. Ends this process when the server is gone."""
    head = incoming.read(HEAD.size)
    if len(head) < HEAD.size:
        os._exit(0)
    kind, length = HEAD.unpack(head)
    data = incoming.read(length)
    if len(data) < length:
        os._exit(0)
    return data if kind == b"B" else json.loads(data)


class _Lines(logging.Handler):
    def __init__(self):
        super().__init__(logging.INFO)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        if len(self.lines) < 20:
            self.lines.append(record.getMessage()[:300])


def main() -> None:
    """Answers questions about one backup until the server closes the pipe."""
    import resource

    resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))  # it has no reason to write a file
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.nice(5)
    incoming, outgoing = sys.stdin.buffer, sys.stdout.buffer
    lines = _Lines()
    logger = logging.getLogger("second_wind")
    logger.setLevel(logging.INFO)
    logger.addHandler(lines)
    browser, downloads, count = None, {}, 0
    while True:
        q = _next(incoming)
        try:
            for done in q["ended"]:
                downloads.pop(done, None)
            if first := q.get("open"):
                size = first["chunk_size"]
                disks = [d | {"chunks": _Blocks(n, -(-d["size"] // size))} for n, d in enumerate(first["disks"])]
                browser = Browser(_Remote(size, incoming, outgoing), {"disks": disks})
            if browser is None:
                raise BackupError("This backup can't be read")
            if q["do"] == "describe":
                answer = browser.describe()
            elif q["do"] == "list":
                answer = browser.list(q["volume"], q["path"])
            elif q["do"] == "download":
                if len(downloads) >= DOWNLOADS:
                    raise BackupError("Too many downloads at the same time")
                name, length, content = browser.download(q["volume"], q["path"])
                count += 1
                downloads[count] = content
                answer = {"id": count, "name": name, "size": length}
            else:
                answer = next(downloads[q["id"]], None)
        except BackupError as e:
            message = {"error": str(e)}
        except Exception as e:
            message = {"error": "This part of the disk can't be read"}
            logger.info("Reading inside a backup failed: %r", e)
        else:
            message = answer if isinstance(answer, bytes) else {"answer": answer}
        if isinstance(message, dict):
            message["log"], lines.lines = lines.lines, []
        outgoing.write(_pack(message))
        outgoing.flush()
