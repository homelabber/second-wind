"""Second copies: backups that a job also keeps on another storage, such as Azure next to a Synology.

A copy is a complete backup of its own, signed again and, if that storage is encrypted, encrypted with its own key.
Every block is checked when it is read, so damage isn't copied.
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

from .backup import Cancelled, apply_retention, belongs, no_progress
from .config import Job
from .errors import BackupError
from .repository import Repository, select_expired

log = logging.getLogger(__name__)
GIVE_UP_AFTER = 3  # failures in a row: then it is the storage, not a backup
OURS = ("trusted", "fingerprint", "signature", "map_sha256", "format")  # what each repository adds to a summary itself


def missing(source: Repository, target: Repository, job: Job) -> list[dict]:
    """The backups of a job that the target lacks and would keep, newest first."""
    there: dict[str, list[dict]] = {}
    for b in target.backups():
        if b["trusted"]:
            there.setdefault(b["vm_id"], []).append(b)
    wanted: dict[str, list[dict]] = {}
    for b in source.backups():
        if b["trusted"] and belongs(b["vm_name"], b["vm"], job.vms, job.categories):
            wanted.setdefault(b["vm_id"], []).append(b)
    found = []
    for vm_id, backups in wanted.items():
        have = there.get(vm_id, [])
        ids = {b["id"] for b in have}
        new = [b for b in backups if b["id"] not in ids]
        expired = {b["id"] for b in select_expired(have + new, job.copy["retention"])}
        found += [b for b in new if b["id"] not in expired]
    return sorted(found, key=lambda b: (b["created"], b["id"]), reverse=True)


def known_blocks(source: Repository, target: Repository) -> dict[str, str]:
    """What blocks of the source are called on the target, learned from backups that are on both.

    An encrypted storage has its own names, so without this every block would have to be read to find out.
    """
    names: dict[str, str] = {}
    copies = {(b["vm_id"], b["id"]): b for b in target.backups() if b["trusted"]}
    per_vm: dict[str, int] = {}
    for b in reversed(source.backups()):
        twin = copies.get((b["vm_id"], b["id"]))
        if not b["trusted"] or not twin or per_vm.get(b["vm_id"], 0) >= 3:
            continue
        per_vm[b["vm_id"]] = per_vm.get(b["vm_id"], 0) + 1
        try:
            pairs = zip(source.load(b)["disks"], target.load(twin)["disks"], strict=True)
            for one, two in pairs:
                names.update((s, t) for s, t in zip(one["chunks"], two["chunks"], strict=True) if s and t)
        except (BackupError, ValueError) as e:  # only costs time
            log.info("Can't compare the two copies of backup %s: %s", b["id"], e)
    return names


def copy_backup(source: Repository, target: Repository, b: dict, names: dict, progress, pause) -> int:
    """Copy one backup. Returns the bytes written. `names` is used, and added to."""
    full = source.load(b)
    needed: dict[str, int] = {}
    for d in full["disks"]:
        for i, block in enumerate(d["chunks"]):
            if block and not (block in names and target.has_chunks([names[block]])):
                needed[block] = min(source.chunk_size, d["size"] - i * source.chunk_size)

    def transfer(item: tuple[str, int]) -> tuple[str, str | None, int]:
        name, written = target.store_chunk(source.read_chunk(*item))
        pause(written)
        return item[0], name, written

    total, written, done = sum(needed.values()), 0, 0
    with ThreadPoolExecutor(target.workers) as pool:
        for block, name, n in target.bounded_map(pool, transfer, needed.items()):
            names[block] = name
            written += n
            done += needed[block]
            progress(done=done, total=total)
    summary = {k: v for k, v in b.items() if k not in OURS} | {"written": written}
    target.commit(summary, [[c and names[c] for c in d["chunks"]] for d in full["disks"]])
    return written


def copy_job(source: Repository, target: Repository, job: Job, progress=no_progress, pause=lambda n: None) -> tuple:
    """Copy what the target lacks, then apply its own retention. Returns (copied, failed)."""
    if source.chunk_size != target.chunk_size:
        raise BackupError("The two storages cut disks into blocks of different sizes, so nothing can be copied")
    copied, failed, in_a_row = 0, set(), 0
    with target.lock(f"second copy of {job.name}", progress):
        progress(step="Comparing the storages", done=0, total=0)
        names = known_blocks(source, target)
        # Look again afterwards: a backup may have finished meanwhile.
        while todo := [b for b in missing(source, target, job) if b["id"] not in failed]:
            for n, b in enumerate(todo, 1):
                what = f"{b['vm_name']} of {b['created'][:16].replace('T', ' ')} UTC"
                progress(vm=b["vm_name"], vm_number=n, vm_count=len(todo), step="Copying", done=0, total=0)
                try:
                    written = copy_backup(source, target, b, names, progress, pause)
                    log.info("Copied %s, %.2f GiB added", what, written / 2**30)
                    copied, in_a_row = copied + 1, 0
                except Cancelled:
                    raise
                except Exception as e:  # including those of the Azure library
                    failed.add(b["id"])
                    if not any(x["id"] == b["id"] for x in source.backups()):
                        log.info("%s was removed by retention while it was being copied", what)
                        failed.discard(b["id"])
                        break
                    log.error("%s was not copied: %s", what, e)
                    in_a_row += 1
                    if in_a_row == GIVE_UP_AFTER:
                        raise BackupError(f"Stopped after {in_a_row} backups in a row could not be copied") from e
        if any(job.copy["retention"].values()):
            progress(vm="", step="Removing expired copies", done=0, total=0)
            apply_retention(target, replace(job, retention=job.copy["retention"]))
    return copied, len(failed)
