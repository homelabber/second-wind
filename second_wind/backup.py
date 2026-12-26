"""Back up VMs: recovery point -> temporary powered-off copy -> one image per disk -> repository."""

from __future__ import annotations

import contextvars
import fnmatch
import logging
import re
import struct
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import requests

from . import BUILD, changes
from .config import Job
from .errors import BackupError
from .nutanix import ImageReader, Journal, PrismCentral, Workspace
from .repository import Repository, select_expired

log = logging.getLogger(__name__)
QCOW2_MAGIC = b"QFI\xfb"
DOWNLOAD_ATTEMPTS = 3
RETRY_SECONDS = 600  # before failed VMs are tried again


class Cancelled(BackupError):
    """Raised by a progress callback to stop the work; temporary objects are still removed."""


def no_progress(**_):
    """Stands in when nobody wants to follow the progress."""
    pass


def counted(stream, progress, **fixed):
    """Pass a stream through while reporting how many bytes went by."""
    done = 0
    for piece in stream:
        yield piece
        done += len(piece)
        progress(done=done, **fixed)


KEPT = re.compile(r"-before-restore-\d{8}-\d{4}$")


def matches(name: str, patterns: list[str]) -> bool:
    """A VM that was kept when it was replaced is only backed up when a job names it exactly, not by a wildcard."""
    return any(name == p or (fnmatch.fnmatchcase(name, p) and not KEPT.search(name)) for p in patterns)


def belongs(name: str, vm: dict, patterns: list[str], categories: list[dict]) -> bool:
    """Whether a VM is part of a job, by its name or by a category."""
    if matches(name, patterns):
        return True
    mine = {c.get("extId") for c in vm.get("categories") or []}
    return not KEPT.search(name) and any(c["id"] in mine for c in categories)


ITSELF = "it is Prism Central itself, which Nutanix doesn't allow backups of. Use Prism Central's own backup instead"
REFUSED = re.compile(r"task CreateRecoveryPoint failed|POST config/recovery-points: HTTP 4")


def refused_as_itself(vm: dict, problem: str) -> bool:
    """Whether a failed backup only shows that this VM is Prism Central. It takes more than the VM's address."""
    said = "not permitted on a prism central vm" in problem.lower()
    return bool(REFUSED.search(problem)) and (said or vm.get("itself") == "maybe")


def select_vms(
    vms: list[dict], patterns: list[str], temporary: set[str], categories: list[dict] = ()
) -> tuple[list[dict], list[str]]:
    """Returns the matching VMs, and descriptions of the patterns and categories that matched nothing."""
    vms = [v for v in vms if v["extId"] not in temporary]
    missing = [repr(p) for p in patterns if not any(matches(v["name"], [p]) for v in vms)]
    missing += [f"category {c['name']}" for c in categories if not any(belongs(v["name"], v, [], [c]) for v in vms)]
    chosen = (v for v in vms if belongs(v["name"], v, patterns, categories))
    return sorted(chosen, key=lambda v: v["name"]), missing


def vms_kept(vms: list[dict], patterns: list[str], categories: list[dict] = ()) -> list[str]:
    """Names a wildcard would have matched. Logged, so nobody can dodge backups unnoticed by renaming a VM."""
    wanted = {c["id"] for c in categories}
    return [
        v["name"]
        for v in vms
        if not belongs(v["name"], v, patterns, categories)
        and (
            any(fnmatch.fnmatchcase(v["name"], p) for p in patterns)
            or wanted & {c.get("extId") for c in v.get("categories") or []}
        )
    ]


def is_vm_disk(disk: dict) -> bool:
    return (disk.get("backingInfo") or {}).get("$objectType", "").endswith(".VmDisk")


def address(disk: dict) -> str:
    """Where a disk sits in its VM, such as SCSI.0. It is what identifies a disk between copies."""
    a = disk["diskAddress"]
    return f"{a['busType']}.{a.get('index', 0)}"


def names_data_file(head: bytes) -> bool:
    """Whether a qcow2 file keeps its contents in another file, which could be any file of whoever opens it."""
    return head[4:8] == b"\0\0\0\3" and bool(int.from_bytes(head[72:80], "big") & 4)


def check_image(stored: dict, disk_size: int) -> str:
    """Make sure what we downloaded really holds the whole disk. Returns the image format."""
    # The guest decides what its disk starts with, so the header alone proves nothing: an image of exactly the disk's
    # size is the disk itself, even if it looks like something else.
    if stored["head"].startswith(QCOW2_MAGIC) and stored["size"] != disk_size:
        backing, size = struct.unpack(">Q", stored["head"][8:16])[0], struct.unpack(">Q", stored["head"][24:32])[0]
        fmt = "qcow2"
        if backing or names_data_file(stored["head"]):
            raise BackupError("the downloaded image depends on another file")
    else:
        fmt, size = "raw", stored["size"]
    if size < disk_size:
        raise BackupError(f"downloaded {fmt} image holds {size} bytes but the disk has {disk_size}")
    return fmt


def backup_vm(
    prism: PrismCentral, space: Workspace, repo: Repository, vm_id: str, job: Job, state_dir, progress=no_progress
) -> dict:
    """Back up one VM. The summary is written last, so a failure anywhere leaves no half backup behind."""
    consistency = job.consistency
    tracker, key = changes.Tracker(state_dir), f"{repo.id}/{vm_id}"
    started = time.monotonic()
    vm, _ = prism.vm(vm_id)
    now = datetime.now(UTC)
    backup_id = f"{now:%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:6]}"
    label = f"second-wind-{backup_id}"
    warnings = []

    source_disks = {address(d) for d in vm.get("disks") or [] if is_vm_disk(d)}
    for d in vm.get("disks") or []:
        if not is_vm_disk(d):
            warnings.append(f"disk {address(d)} is a volume group and is NOT in this backup")

    progress(step="Taking a recovery point", done=0, total=0)
    log.info("%s: taking a %s-consistent recovery point", vm["name"], consistency)
    rp = space.track(
        "recovery_point",
        prism.create_recovery_point(
            vm_id,
            label,
            (now + timedelta(days=changes.KEEP_DAYS if job.full_read else 2)).isoformat(timespec="seconds"),
            consistency == "application",
        ),
        vm_id,
    )
    rp_data = prism.recovery_point(rp)
    actual = rp_data.get("recoveryPointType")
    if consistency == "application" and actual != "APPLICATION_CONSISTENT":
        warnings.append("application consistency was requested but Nutanix took a crash-consistent recovery point")

    captured, base = {}, {}
    if job.full_read:
        progress(step="Looking up the last backup")
        # Disks that were changed around while the recovery point was taken can't be told apart safely.
        if _disk_places(prism.vm(vm_id)[0]) == _disk_places(vm):
            captured = changes.captured_disks(prism, rp, rp_data, vm, address)
        else:
            log.info("%s: its disks changed during the backup, so changes can't be tracked this time", vm["name"])
        base = changes.previous(tracker, key, repo, prism, job)

    progress(step="Making a temporary copy")
    copy_id = space.track("vm", prism.restore_recovery_point(rp), vm_id)
    copy, _ = prism.vm(copy_id)
    if copy.get("powerState") != "OFF":
        raise BackupError("the temporary copy is not powered off; stopping before anything else touches it")
    disks = [d for d in copy.get("disks") or [] if is_vm_disk(d)]
    if missing := source_disks - {address(d) for d in disks}:
        raise BackupError(f"the recovery point is missing disk(s) {', '.join(sorted(missing))}")

    cluster_id = (vm.get("cluster") or {}).get("extId")
    entries, chunk_lists, written, read, tracked = [], [], 0, 0, {}
    for n, d in enumerate(disks, 1):
        step = f"Disk {n} of {len(disks)}"
        progress(step=step, done=0, total=d["backingInfo"]["diskSizeBytes"])
        info = d["backingInfo"]
        log.info("%s: copying disk %s (%.1f GiB)", vm["name"], address(d), info["diskSizeBytes"] / 2**30)
        image = space.track(
            "image",
            prism.create_image(
                f"{label}-{address(d)}",
                {"$objectType": "vmm.v4.content.VmDiskSource", "extId": info["diskExtId"]},
                cluster_id,
            ),
            vm_id,
        )
        reader = ImageReader(prism, image, info["diskSizeBytes"])
        point, last = captured.get(address(d)), base.get(address(d))
        stored = None
        what = f"{vm['name']}: disk {address(d)}"
        if point and last and (last["disk"], last["size"]) == (point["disk"], info["diskSizeBytes"]):
            stored = _read_changes(prism, repo, reader, last, point, what, progress)
        elif point and last:
            log.info("%s: reading all of it: it was replaced or resized since the last backup", what)
        if stored:
            fmt, full_at = "raw", last["full_at"]
        else:
            progress(done=0, total=info["diskSizeBytes"])
            stored = _read_all(prism, repo, image, what, progress)
            fmt, full_at = check_image(stored, info["diskSizeBytes"]), now.isoformat()
            if point and (fmt != "raw" or stored["size"] != info["diskSizeBytes"]):
                log.info(
                    "%s: later backups have to read all of it as well: Nutanix delivers it as a %s file of %d bytes, "
                    "and the disk has %d",
                    what,
                    fmt,
                    stored["size"],
                    info["diskSizeBytes"],
                )
                point = None
            elif point and not changes.can_read_parts(reader, stored, repo):
                point = None
            elif point:
                log.info("%s: read in full. The next backup can be a fast one", what)
        read += stored["read"]
        if point:
            tracked[address(d)] = point | {"full_at": full_at}
        entries.append(
            {
                "address": d["diskAddress"],
                "disk_size": info["diskSizeBytes"],
                "format": fmt,
                "size": stored["size"],
                "sha256": stored["sha256"],
                "storage_container": (info.get("storageContainer") or {}).get("extId"),
            }
        )
        chunk_lists.append(stored["chunks"])
        written += stored["written"]
        space.discard({"kind": "image", "id": image, "source_vm": vm_id})

    if (vm.get("vtpmConfig") or {}).get("isVtpmEnabled"):
        warnings.append("vTPM contents can't be backed up; keep BitLocker recovery keys elsewhere")
    summary = {
        "id": backup_id,
        "vm_id": vm_id,
        "vm_name": vm["name"],
        "created": now.isoformat(timespec="milliseconds"),  # fine enough to keep quick successive backups in order
        "consistency": "application" if actual == "APPLICATION_CONSISTENT" else "crash",
        "disks": entries,
        "written": written,
        "read": read,
        "seconds": round(time.monotonic() - started),
        "warnings": warnings,
        "vm": vm,
    }
    repo.commit(summary, chunk_lists)
    _keep_recovery_point(prism, space, tracker, key, rp if tracked else None, tracked, summary, job)
    for w in warnings:
        log.warning("%s: %s", vm["name"], w)
    log.info(
        "%s: done, backup %s, %.2f GiB read, %.2f GiB stored",
        vm["name"],
        backup_id,
        read / 2**30,
        written / 2**30,
    )
    return summary


def _disk_places(vm: dict) -> dict[str, set[str]]:
    return {address(d): changes.disk_ids(d) for d in vm.get("disks") or []}


def _read_all(prism: PrismCentral, repo: Repository, image: str, what: str, progress) -> dict:
    """Download and store a whole disk."""
    for attempt in range(1, DOWNLOAD_ATTEMPTS + 1):
        try:
            stored = repo.store_disk(counted(prism.download_image(image), progress))
            return stored | {"read": stored["size"]}
        except requests.RequestException as e:
            if attempt == DOWNLOAD_ATTEMPTS:
                raise BackupError(f"{what}: download failed: {e}") from e
            # Blocks already stored are recognised, so the retry only re-reads them.
            log.info("%s: download interrupted (%s), starting the disk again", what, e)
            time.sleep(prism.retry_seconds * attempt)
    raise AssertionError("unreachable")


def _read_changes(prism, repo: Repository, reader: ImageReader, last: dict, point: dict, what: str, progress):
    """Store only what changed. Returns None if that isn't possible, and then the whole disk is read."""
    try:
        stored = changes.read_changes(prism, repo, reader, last, point, progress)
    except Cancelled:
        raise
    except changes.WrongChanges as e:
        log.warning("%s: %s. Reading all of it instead", what, e)
        return None
    except (BackupError, requests.RequestException) as e:
        log.info("%s: reading all of it: %s", what, e)
        return None
    log.info("%s: read only what changed, %.2f of %.1f GiB", what, stored["read"] / 2**30, stored["size"] / 2**30)
    return stored


def _keep_recovery_point(prism, space: Workspace, tracker, key, rp, tracked, summary, job) -> None:
    """The next backup is compared with this recovery point, so it stays. The one before it is removed."""
    record = rp and {
        "recovery_point": rp,
        "backup": summary["id"],
        "job": job.id,
        "created": summary["created"],
        "disks": tracked,
    }
    try:
        tracker.replace(key, record)
        if rp:
            space.journal.remove(rp)
        tracker.remove_stale(prism, key)
    except (BackupError, requests.RequestException, OSError) as e:  # the backup itself is complete
        log.info("%s: the next backup may have to read whole disks: %s", summary["vm_name"], e)


class Board:
    """Combines the progress of VMs that are backed up at the same time into one report."""

    def __init__(self, total: int, progress):
        self.total, self.progress = total, progress
        self.done = 0
        self._running: dict[str, dict] = {}
        self._mutex = threading.Lock()

    def of(self, name: str):
        """The progress callback for one VM."""

        def report(**update):
            with self._mutex:
                self._running[name] = self._running.get(name, {"vm": name, "step": "", "done": 0, "total": 0}) | update
                self._show()

        return report

    def finished(self, name: str) -> None:
        with self._mutex:
            self._running.pop(name, None)
            self.done += 1
            if self._running:
                self._show()

    def _show(self) -> None:
        now = [dict(r) for r in self._running.values()]
        number = min(self.done + 1, self.total)
        self.progress(**now[0], vm_number=number, vm_count=self.total, at_once=now if len(now) > 1 else [])


def stop_time(stop_at: str, now: datetime) -> datetime | None:
    """The first time after now that a clock shows stop_at."""
    if not stop_at:
        return None
    hour, minute = map(int, stop_at.split(":"))
    end = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return end if end > now else end + timedelta(days=1)


def _one_vm(prism: PrismCentral, repo: Repository, job: Job, state_dir, vm: dict, progress) -> tuple[str, str]:
    """Back up one VM and clean up after it. Returns ("", "") or why it failed, and what is left on the cluster."""
    journal, problem, left = Journal.new(state_dir), "", ""
    space = Workspace(prism, journal)
    try:
        progress(step="Starting", done=0, total=0)
        backup_vm(prism, space, repo, vm["extId"], job, state_dir, progress)
    except Cancelled:
        raise
    except (BackupError, requests.RequestException, OSError) as e:
        problem = str(e) or type(e).__name__
    except Exception as e:  # e.g. an Azure SDK error; one VM must not stop the others
        problem = f"{type(e).__name__}: {e}"
        log.exception("%s: unexpected problem", vm["name"])
    finally:
        if space.cleanup():
            left = "temporary objects remain; they are retried automatically"
        journal.close()
    return problem, left


def run_job(prism: PrismCentral, repo: Repository, job: Job, state_dir, progress=no_progress) -> bool:
    """Back up every VM of a job, then apply retention. Returns True if everything worked."""
    log.info("Second Wind version %s", BUILD)
    stop = stop_time(job.stop_at, datetime.now())
    with repo.lock(f"backup job {job.name}", progress):
        found = prism.mark_itself(prism.vms())
        vms, missing = select_vms(found, job.vms, Journal.all_ids(state_dir), job.categories)
        ok = not missing
        for v in vms_kept(found, job.vms, job.categories):
            log.info("Skipping %s: it was kept when a VM was replaced. Add it to the job by name to back it up", v)
        for p in missing:
            log.error("Job %s: no VM matches %s", job.name, p)
        for v in vms:
            if v["itself"] == "yes":
                log.info("Skipping %s: %s", v["name"], ITSELF)
        if vms and all(v["itself"] == "yes" for v in vms):
            log.error("Job %s: there is nothing else to back up", job.name)
            ok = False
        vms = [v for v in vms if v["itself"] != "yes"]
        if stop:  # whoever was left out last time goes first
            last = {b["vm_id"]: b["created"] for b in repo.backups() if b["trusted"]}
            vms.sort(key=lambda v: last.get(v["extId"], ""))

        def run(vm: dict, board: Board, last_try: bool) -> str:
            """Returns "done", "failed" or "late"."""
            if stop and datetime.now() >= stop:
                return "late"
            problem, left = _one_vm(prism, repo, job, state_dir, vm, board.of(vm["name"]))
            board.finished(vm["name"])
            if left:
                log.error("%s: %s", vm["name"], left)
            if problem and refused_as_itself(vm, problem):
                log.warning("%s: not backed up, because %s", vm["name"], ITSELF)
                return "left" if left else "itself"
            if problem and last_try:
                log.error("%s: backup FAILED: %s", vm["name"], problem)
            elif problem:
                log.info("%s: did not work, will be tried again: %s", vm["name"], problem)
            return "failed" if problem else "left" if left else "done"

        waiting = vms
        for attempt in range(job.retries + 1):
            if attempt:
                again = datetime.now() + timedelta(seconds=RETRY_SECONDS)
                if stop and again >= stop:
                    for vm in waiting:
                        log.error("%s: backup FAILED, and the backup window ends before another try", vm["name"])
                    break
                while datetime.now() < again:
                    progress(vm="", step=f"Trying again at {again:%H:%M}", done=0, total=0, at_once=[])
                    time.sleep(min(1.0, RETRY_SECONDS))
            results = _side_by_side(
                run, waiting, Board(len(waiting), progress), job.vms_at_once, attempt == job.retries
            )
            late = [vm["name"] for vm, r in zip(waiting, results, strict=True) if r == "late"]
            ok = ok and "left" not in results and set(results) != {"itself"}
            if late:
                log.error(
                    "Not backed up, because the backup window ended: %s. They go first next time", ", ".join(late)
                )
                ok = False
            waiting = [vm for vm, r in zip(waiting, results, strict=True) if r == "failed"]
            if not waiting:
                break
        ok = ok and not waiting
        if any(job.retention.values()):
            progress(vm="", step="Removing expired backups", done=0, total=0, at_once=[])
            apply_retention(repo, job)
    return ok


def _side_by_side(run, vms: list[dict], board: Board, at_once: int, last_try: bool) -> list[str]:
    """Run run(vm, board, last_try) for all VMs, some at the same time."""
    with ThreadPoolExecutor(max(1, at_once)) as pool:
        # A copy of the context keeps the log lines of these threads with their activity.
        futures = [pool.submit(contextvars.copy_context().run, run, vm, board, last_try) for vm in vms]
        results, problem = [], None
        for f in futures:
            try:
                results.append(f.result())
            except BaseException as e:  # wait for the others: they still have to clean up
                problem = e if problem is None or isinstance(e, Cancelled) else problem
                pool.shutdown(wait=False, cancel_futures=True)
    if problem:
        raise problem
    return results


def apply_retention(repo: Repository, job: Job) -> int:
    """Delete a job's expired backups. The caller must hold the repository lock.

    Untrusted ones are neither deleted nor counted, or forged new backups could push out the real ones.
    """
    by_vm: dict[str, list[dict]] = {}
    untrusted = 0
    for b in repo.backups():
        if belongs(b["vm_name"], b["vm"], job.vms, job.categories):
            if not b["trusted"]:
                untrusted += 1
                continue
            by_vm.setdefault(b["vm_id"], []).append(b)
    if untrusted:  # one line, and none of their contents: whoever forged them chose those
        log.warning("%d backups are not signed by this server; retention leaves them alone", untrusted)
    expired = [b for group in by_vm.values() for b in select_expired(group, job.retention)]
    for b in expired:
        log.info("Removing expired backup %s of %s", b["id"], b["vm_name"])
        repo.forget(b)
    if expired:
        log.info("Removed %d unused files", repo.collect_garbage())
    return len(expired)
