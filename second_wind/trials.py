"""Automatic restore tests: restore a backup as a separate VM without a network, start it, look, and remove it again."""

from __future__ import annotations

import json
import logging
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from .backup import no_progress
from .errors import BackupError
from .nutanix import PrismCentral, Workspace
from .repository import Repository
from .restore import looks_like_image, restore_vm

log = logging.getLogger(__name__)
STARTED = 20 * 2**20  # a computer without a working system reads far less than this before it gives up


class Results:
    """The last test of each VM, kept in tests.json."""

    _mutex = threading.Lock()

    def __init__(self, state_dir: Path):
        self.path = Path(state_dir) / "tests.json"

    def all(self) -> dict[str, dict]:
        """By VM id."""
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}

    def add(self, vm_id: str, result: dict) -> None:
        with self._mutex:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.all() | {vm_id: result}, indent=1))
            tmp.replace(self.path)


def choose(backups: list[tuple[str, dict]], results: dict[str, dict], max_bytes: int) -> tuple[str, dict] | None:
    """The newest backup of the VM whose last test is longest ago, as (storage, backup)."""
    newest: dict[str, tuple[str, dict]] = {}
    for repo_id, b in backups:
        if b["trusted"] and b["disks"] and sum(d["disk_size"] for d in b["disks"]) <= max_bytes:
            before = newest.get(b["vm_id"])
            if not before or b["created"] > before[1]["created"]:
                newest[b["vm_id"]] = (repo_id, b)
    return min(
        newest.values(),
        key=lambda x: (results.get(x[1]["vm_id"], {}).get("time", ""), x[1]["vm_name"]),
        default=None,
    )


def test_restore(
    prism: PrismCentral,
    space: Workspace,
    repo: Repository,
    backup: dict,
    *,
    minutes: float,
    look_inside,
    progress=no_progress,
    **address,
) -> tuple[bool | None, str]:
    """Returns whether it works, None if that isn't certain, and what was found.

    Raises BackupError if the backup turns out not to work.

    The VM is in the journal from the start, so it is removed whatever happens, also after a crash.
    """
    volumes = look_inside(backup)
    name = f"second-wind-test-{backup['id']}"
    log.info("Restoring %s of %s as %s, without a network", backup["vm_name"], backup["created"][:16], name)
    vm_id = restore_vm(prism, space, repo, backup, name=name, temporary=True, progress=progress, **address)
    # From here on the disks are known to be complete: Nutanix has compared their checksums.
    began = datetime.now(UTC)
    prism.power(vm_id, "power-on")
    deadline, read = time.monotonic() + minutes * 60, None
    while time.monotonic() < deadline:
        progress(step="Waiting for the test VM to start", done=0, total=0)
        time.sleep(min(prism.poll_seconds, max(0.0, deadline - time.monotonic())))
        if prism.vm(vm_id)[0].get("powerState") != "ON":
            raise BackupError("the restored VM did not keep running")
    try:
        read = prism.read_by_vm(vm_id, began)
    except BackupError as e:
        log.info("Nutanix has no figures about the test VM: %s", e)
    files = f"{volumes} file system{'s' * (volumes != 1)} readable, " if volumes else ""
    if read is None:
        return None, f"{files}the VM runs. Whether its system started could not be measured"
    if read < STARTED:
        log.warning(
            "%s: the test VM ran, but read only %.1f MB from its disks in %g minutes, so its system may not have "
            "started. Restore it yourself and look at its console",
            backup["vm_name"],
            read / 2**20,
            minutes,
        )
        return None, f"{files}the VM runs, but its system may not have started"
    return True, f"{files}the VM started and read {read / 2**20:.0f} MB from its disks"


def testable(repo: Repository, backup: dict) -> str:
    """Why a backup can't be tested by restoring it, or nothing."""
    for d in backup["disks"]:
        if d["format"] == "raw" and looks_like_image(b"".join(repo.read_disk(d, 0, 512))):
            return "one of its disks looks like a virtual disk file, which is never handed to Nutanix"
    return ""
