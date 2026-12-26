"""The audit log: who did what, from where. The pages can read it, but nothing in them can change or clear it.

Each entry also goes to the system log, from where it can be sent to another machine.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

log = logging.getLogger(__name__)
FILE_BYTES = 5 * 2**20
FILES = 20  # full ones kept besides the current one

# What to write for each address that changes something or hands out data. {job}, {storage}, {user} and so on are filled
# in by web.py. Addresses that aren't here and only read are not logged; tests make sure no other one is missing.
WORDS = {
    "logout": "Signed out",
    "password": "Changed their own password",
    "start_two_factor": "Began setting up two-factor sign-in",
    "confirm_two_factor": "Turned on two-factor sign-in",
    "stop_two_factor": "Turned off two-factor sign-in",
    "new_codes": "Made new one-time codes",
    "save_sso": "Changed the sign-in through {provider}",
    "remove_sso": "Turned off the sign-in through {provider}",
    "add_user": "Added user {name}",
    "edit_user": "Changed user {user}",
    "remove_user": "Removed user {user}",
    "download_audit": "Downloaded the audit log",
    "show_keys": "Looked at the recovery key",
    "keys_saved": "Confirmed that the recovery key is saved",
    "adopt_key": "Entered the recovery key of an earlier server",
    "replace_key": "Replaced the recovery key",
    "accept_backups": "Trusted backups without a valid signature",
    "cancel": "Cancelled {activity}",
    "cleanup": "Started a clean-up of temporary objects",
    "run": "Started a backup with job {job}",
    "copy": "Started the second copy of job {job}",
    "run_test": "Started a restore test",
    "prune": "Applied the retention of job {job}",
    "verify": "Started a check of storage {storage}",
    "restore": "Restored {backup} as a new VM {name}",
    "replace": "Replaced a VM with {backup}",
    "volumes": "Looked into {backup} for files",
    "download_file": "Downloaded {path} from {backup}",
    "download": "Downloaded a disk of {backup}",
    "save_nutanix": "Changed the connection to Nutanix",
    "inspect_certificate": "Looked at the certificate of {address}",
    "member_certificates": "Looked for certificates of cluster members",
    "trust_certificate": "Approved certificates",
    "distrust_certificate": "Removed the certificate of {address}",
    "save_alerts": "Changed the alerts",
    "save_limits": "Changed the speed limit",
    "save_tests": "Changed the restore tests",
    "save_appearance": "Changed the appearance",
    "save_restore": "Changed the restore connection",
    "add_storage": "Added storage {name}",
    "edit_storage": "Changed storage {storage}",
    "remove_storage": "Removed storage {storage}",
    "recover": "Started to recover deleted backups in {storage}",
    "own_settings": "Opened the settings of an earlier server in {storage}",
    "unlock": "Unlocked storage {storage}",
    "add_job": "Created job {name}",
    "edit_job": "Changed job {job}",
    "delete_job": "Deleted job {job}",
}


class Audit:
    """Entries, one JSON object per line. Full files are renamed, and the oldest ones removed."""

    def __init__(self, state_dir: Path):
        self.path = state_dir / "audit.jsonl"
        self._mutex = threading.Lock()

    def add(self, who: str, address: str, text: str, ok: bool = True) -> None:
        """Write an entry. A full disk must not lock everyone out, so failing to write is only reported."""
        entry = {
            "time": datetime.now(UTC).isoformat(timespec="seconds"),
            "user": who,
            "address": address or "",
            "text": text[:500],
            "ok": ok,
        }
        log.info("Audit: %s (%s): %s%s", who or "nobody", address, entry["text"], "" if ok else " - refused")
        line = json.dumps(entry).encode() + b"\n"
        try:
            with self._mutex:
                if self.path.exists() and self.path.stat().st_size + len(line) > FILE_BYTES:
                    self._turn_over()
                # Appending never touches earlier entries, not even if the server stops halfway.
                fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, "a+b") as f:
                    if f.seek(0, os.SEEK_END):
                        f.seek(-1, os.SEEK_END)
                        if f.read(1) != b"\n":  # cut off by a crash; don't let that spoil this entry too
                            line = b"\n" + line
                    f.write(line)
        except OSError as e:
            log.error("Cannot write to the audit log: %s", e)

    def _turn_over(self) -> None:
        self._old(FILES).unlink(missing_ok=True)
        for n in range(FILES - 1, 0, -1):
            if self._old(n).exists():
                self._old(n).replace(self._old(n + 1))
        self.path.replace(self._old(1))

    def _old(self, n: int) -> Path:
        return self.path.with_name(f"audit.{n}.jsonl")

    def entries(self) -> Iterator[dict]:
        """All entries, newest first. Reads one file at a time. Lines cut off by a crash are skipped."""
        for path in [self.path, *map(self._old, range(1, FILES + 1))]:
            try:
                lines = path.read_bytes().splitlines()
            except FileNotFoundError:
                continue
            for line in reversed(lines):
                try:
                    entry = json.loads(line)
                    yield {k: entry[k] for k in ("time", "user", "address", "text", "ok")}
                except (ValueError, KeyError, TypeError):
                    continue

    def csv(self) -> Iterator[str]:
        """Everything as a table for a spreadsheet, newest first."""
        yield _row(["Time (UTC)", "User", "Address", "Action", "Result"])
        for e in self.entries():
            yield _row([e["time"], e["user"], e["address"], e["text"], "Done" if e["ok"] else "Refused"])


def _row(cells: list) -> str:
    """One line. Names come from people and VMs; a leading quote stops a spreadsheet from running one as a formula."""
    out = io.StringIO()
    csv.writer(out).writerow([f"'{c}" if str(c)[:1] in "=+-@\t\r" and c else c for c in cells])
    return out.getvalue()
