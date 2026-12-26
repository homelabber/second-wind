"""Reads only what changed on a disk since its previous backup.

Nutanix compares two recovery points and lists the regions that differ. So the recovery point of the last backup
stays on the cluster until the next one has taken its place.

A change that is missed would spoil every later backup without anyone noticing. Therefore any doubt means reading the
whole disk instead, every run compares a random sample of blocks that are said to be unchanged, and whole disks are
read again regularly.
"""

from __future__ import annotations

import json
import logging
import random
import threading
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import requests

from .config import Job
from .errors import BackupError
from .nutanix import ApiError, ImageReader, PrismCentral
from .repository import Repository

log = logging.getLogger(__name__)
KEEP_DAYS = 14  # how long Nutanix keeps the recovery point if no newer backup replaces it
SAMPLE = 16  # blocks compared per disk and run
MANY = 4000  # some versions of Nutanix are reported to make mistakes in longer lists, so more is compared then
READERS = 4
BLOCKS_AT_ONCE = 4


class WrongChanges(BackupError):
    """Nutanix said a block is unchanged, but it isn't."""


class Tracker:
    """Remembers, per storage and VM, which recovery point belongs to the last backup. Kept in changes.json."""

    _mutex = threading.Lock()

    def __init__(self, state_dir: Path):
        self.path = Path(state_dir) / "changes.json"

    def _load(self) -> dict[str, dict]:
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}

    def _save(self, records: dict) -> None:
        if not records:
            self.path.unlink(missing_ok=True)
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(records, indent=1))
        tmp.replace(self.path)

    def get(self, key: str) -> dict | None:
        with self._mutex:
            return self._load().get(key)

    def replace(self, key: str, record: dict | None) -> None:
        """Remember a new recovery point, or none. The one before is listed for removal."""
        with self._mutex:
            records = self._load()
            old = records.pop(key, None)
            stale = [*old["stale"], old["recovery_point"]] if old else []
            if record or stale:
                records[key] = (record or {"recovery_point": None, "job": "", "created": ""}) | {
                    "stale": [i for i in stale if i]
                }
            self._save(records)

    def unused(self, jobs: Iterable[Job]) -> list[str]:
        """Keys whose job is gone or reads everything, or that no backup has renewed for long."""
        tracking = {j.id for j in jobs if j.full_read}
        oldest = (datetime.now(UTC) - timedelta(days=KEEP_DAYS)).isoformat()
        with self._mutex:
            return [k for k, r in self._load().items() if r["job"] not in tracking or r["created"] < oldest]

    def remove_stale(self, prism: PrismCentral, key: str) -> bool:
        """Delete replaced recovery points. What fails is tried again next time, and expires by itself anyway."""
        done = []
        for rp in (self.get(key) or {}).get("stale", []):
            try:
                prism.delete_recovery_point(rp)
            except ApiError as e:
                if e.status != 404:
                    log.info("Could not remove recovery point %s yet: %s", rp, e)
                    continue
            except BackupError as e:
                log.info("Could not remove recovery point %s yet: %s", rp, e)
                continue
            done.append(rp)
        with self._mutex:
            records = self._load()
            if record := records.get(key):
                record["stale"] = [i for i in record["stale"] if i not in done]
                if not record["stale"] and not record["recovery_point"]:
                    del records[key]
                self._save(records)
                return not record["stale"]
        return True


def disk_ids(disk: dict) -> set[str]:
    return {i for i in (disk.get("extId"), (disk.get("backingInfo") or {}).get("diskExtId")) if i}


def captured_disks(prism: PrismCentral, rp: str, rp_data: dict, vm: dict, address: Callable) -> dict[str, dict]:
    """How Nutanix calls each disk inside a recovery point, by the disk's address. Leaves out what isn't certain."""
    points = rp_data.get("vmRecoveryPoints") or []
    if len(points) != 1 or not points[0].get("extId"):
        log.info("Changes can't be tracked: Nutanix lists %d VMs in the recovery point instead of one", len(points))
        return {}
    vm_rp = points[0]["extId"]
    captured = points[0].get("diskRecoveryPoints") or prism.vm_recovery_point(rp, vm_rp).get("diskRecoveryPoints") or []
    found = {}
    for d in vm.get("disks") or []:
        same = [c for c in captured if c.get("diskExtId") in disk_ids(d) and c.get("diskRecoveryPointExtId")]
        if len(same) == 1:
            reference = {
                "recoveryPointExtId": rp,
                "vmRecoveryPointExtId": vm_rp,
                "diskRecoveryPointExtId": same[0]["diskRecoveryPointExtId"],
            }
            found[address(d)] = {"disk": same[0]["diskExtId"], "reference": reference}
        elif (d.get("backingInfo") or {}).get("$objectType", "").endswith(".VmDisk"):
            log.info(
                "Changes of disk %s can't be tracked: it is %s, but the recovery point lists %s",
                address(d),
                " or ".join(sorted(disk_ids(d))) or "without an id",
                ", ".join(str(c.get("diskExtId")) for c in captured[:20]) or "no disks",
            )
    return found


def previous(tracker: Tracker, key: str, repo: Repository, prism: PrismCentral, job: Job) -> dict[str, dict]:
    """The disks of the last backup that changes can be added to, by address, each with its blocks."""
    record = tracker.get(key)
    if not record or not record["recovery_point"]:
        log.info("Reading whole disks, because there is no earlier backup to compare with yet")
        return {}
    try:
        prism.recovery_point(record["recovery_point"])
        base = repo.find(record["backup"])  # raises unless we signed it
    except BackupError as e:
        log.info("Reading whole disks, because the last backup can't be built on: %s", e)
        return {}
    # Half a day of slack, or a daily job would drift past the limit by some seconds and wait another day.
    oldest = (datetime.now(UTC) - timedelta(days=job.full_read, hours=-12)).isoformat()
    blocks = {f"{d['address']['busType']}.{d['address'].get('index', 0)}": d for d in base["disks"]}
    usable = {}
    for address, t in record["disks"].items():
        disk = blocks.get(address)
        if t["full_at"] < oldest:
            log.info("Disk %s: time to read all of it again", address)
        elif disk and disk["format"] == "raw" and disk["size"] == disk["disk_size"]:
            usable[address] = t | {"size": disk["size"], "chunks": disk["chunks"]}
    return usable


def touched(regions: list[tuple[int, int, bool]], size: int, block: int) -> tuple[list[int], list[int]]:
    """Which blocks to read, and which are known to be all zeros now."""
    read: set[int] = set()
    zeros: list[list[int]] = []
    for start, length, zero in sorted(regions):
        end = min(start + length, size)
        if start >= end:
            continue
        if zero and zeros and start <= zeros[-1][1]:
            zeros[-1][1] = max(zeros[-1][1], end)
        elif zero:
            zeros.append([start, end])
        else:
            read.update(range(start // block, (end - 1) // block + 1))
    empty: set[int] = set()
    for start, end in zeros:
        for i in range(start // block, (end - 1) // block + 1):
            whole = start <= i * block and end >= min((i + 1) * block, size)
            (empty if whole else read).add(i)
    return sorted(read), sorted(empty - read)


def read_changes(
    prism: PrismCentral, repo: Repository, reader: ImageReader, base: dict, now: dict, progress: Callable
) -> dict:
    """Store a disk as the previous backup plus what changed. Raises if there is any doubt about the result."""
    size, block, chunks = base["size"], repo.chunk_size, list(base["chunks"])
    progress(done=0, total=0)
    regions = prism.changed_regions(now["reference"], base["reference"], size, progress)
    changed, empty = touched(regions, size, block)
    if len(changed) * 2 > len(chunks):
        raise BackupError("more than half of it changed")
    for i in empty:
        chunks[i] = None
    new = {*changed}
    same = [i for i in range(len(chunks)) if i not in new]
    if not repo.has_chunks(chunks[i] for i in same):
        raise BackupError("the storage lacks blocks of the last backup")

    count = SAMPLE * 16 if len(regions) > MANY else SAMPLE
    sample = sorted(random.sample(same, min(count, len(same))))  # noqa: S311
    for _, data, i in _blocks(reader, sample, size, block):
        if (repo.digest(data) if data.count(0) != len(data) else None) != chunks[i]:
            raise WrongChanges("a block differs although Nutanix reported it as unchanged")

    total = sum(min(block, size - i * block) for i in changed)

    def pieces() -> Iterator[tuple[int, bytes]]:
        for done, data, i in _blocks(reader, changed, size, block):
            yield i, data
            progress(done=done, total=total)

    written = repo.store_blocks(chunks, pieces())
    return {"size": size, "sha256": "", "written": written, "chunks": chunks, "read": total}


def _blocks(reader: ImageReader, wanted: list[int], size: int, block: int) -> Iterator[tuple[int, bytes, int]]:
    """Fetch blocks, neighbours together and several requests at once. Yields (bytes so far, data, block number)."""
    runs: list[list[int]] = []
    for i in wanted:
        if runs and runs[-1][-1] == i - 1 and len(runs[-1]) < BLOCKS_AT_ONCE:
            runs[-1].append(i)
        else:
            runs.append([i])
    done, waiting, pool = 0, deque(), ThreadPoolExecutor(READERS)
    todo = iter(runs)
    try:
        while True:
            while len(waiting) < READERS and (run := next(todo, None)):
                waiting.append((run, pool.submit(reader.read, run[0] * block, min((run[-1] + 1) * block, size))))
            if not waiting:
                return
            run, future = waiting.popleft()
            data = future.result()
            for n, i in enumerate(run):
                piece = data[n * block : (n + 1) * block]
                done += len(piece)
                yield done, piece, i
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def can_read_parts(reader: ImageReader, stored: dict, repo: Repository) -> bool:
    """Whether this cluster hands out parts of an image, tried on a disk we have just read in full."""
    block, i = repo.chunk_size, random.randrange(len(stored["chunks"]))  # noqa: S311
    try:
        data = reader.read(i * block, min((i + 1) * block, stored["size"]))
    except (BackupError, requests.RequestException) as e:
        log.info("Later backups have to read whole disks as well: %s", e)
        return False
    if (repo.digest(data) if data.count(0) != len(data) else None) != stored["chunks"][i]:
        log.warning("Later backups have to read whole disks as well: a part of the image differs from the whole")
        return False
    return True
