"""How well everything is protected: which VMs, how recently, and how long the storage will last."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .activities import latest_due
from .backup import belongs

GiB = 2**30
LOW = 0.1  # share of a storage that should stay free


class Space:
    """Remembers once a day how much room each storage has left, to see where it is heading."""

    _mutex = threading.Lock()

    def __init__(self, state_dir: Path):
        self.path = Path(state_dir) / "space.json"

    def all(self) -> dict[str, list]:
        """By storage: [date, free bytes, total bytes], oldest first."""
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}

    def add(self, repo_id: str, space: tuple[int, int] | None, today: str = "") -> None:
        if not space:
            return
        today = today or f"{datetime.now():%Y-%m-%d}"
        with self._mutex:
            data = self.all()
            data[repo_id] = [x for x in data.get(repo_id, []) if x[0] != today][-89:] + [[today, *space]]
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data))
            tmp.replace(self.path)

    def outlook(self, repo_id: str) -> dict | None:
        """Free and total bytes, and the days until it is full if it goes on like in the last month."""
        seen = self.all().get(repo_id)
        if not seen:
            return None
        day, free, total = seen[-1]
        start = f"{datetime.fromisoformat(day) - timedelta(days=30):%Y-%m-%d}"
        first = next(x for x in seen if x[0] >= start and x[2] == total)  # not from before it was enlarged
        days = (datetime.fromisoformat(day) - datetime.fromisoformat(first[0])).days
        shrinking = (first[1] - free) / days if days >= 3 else 0
        return {"free": free, "total": total, "days_left": int(free / shrinking) if shrinking > 0 else None}

    def problem(self, repo_id: str, name: str) -> str:
        """A warning if a storage is getting full, or nothing."""
        now = self.outlook(repo_id)
        if not now:
            return ""
        left = f"Storage {name} has {now['free'] / GiB:,.0f} GiB free of {now['total'] / GiB:,.0f}"
        if now["free"] < now["total"] * LOW:
            return f"{left}, which is less than {LOW:.0%}"
        if now["days_left"] is not None and now["days_left"] < 14:
            return f"{left}, and at this rate it is full in {now['days_left']} days"
        return ""


def overdue(last: str, schedules: list[dict], now: datetime) -> bool:
    """Whether a scheduled backup should have made a newer one by now. Half a day of slack, for long runs."""
    if not schedules:
        return False
    due = max(latest_due(s, now - timedelta(hours=12)) for s in schedules)
    return not last or datetime.fromisoformat(last).astimezone().replace(tzinfo=None) < due


def vm_rows(vms: list[dict], jobs: dict[str, dict], backups: list[dict], tests: dict[str, dict]) -> list[dict]:
    """One line per VM. `backups` are those shown on the pages, newest first; only trusted ones count."""
    now, rows = datetime.now(), []
    for vm in vms:
        mine = [j for j in jobs.values() if belongs(vm["name"], vm, j["vms"], j.get("categories", []))]
        if vm.get("itself") == "yes" or (vm.get("itself") and not mine):
            continue  # Prism Central can't be backed up this way
        kept = [b for b in backups if b["trusted"] and b["vm_id"] == vm["extId"]]
        last = kept[0]["created"] if kept else ""
        places = {b["repository"] for b in kept}
        test = tests.get(vm["extId"])
        rows.append(
            {
                "id": vm["extId"],
                "name": vm["name"],
                "jobs": [j["name"] for j in mine],
                "last": last,
                "backups": len({b["id"] for b in kept}),
                "places": len(places),
                "overdue": overdue(last, [j["schedule"] for j in mine if j["schedule"]], now),
                "test": test and {k: test[k] for k in ("time", "ok", "text")},
            }
        )
    return sorted(rows, key=lambda r: r["name"].lower())


def weekly(rows: list[dict], storages: list[dict]) -> list[str]:
    """The report as short lines for a message."""
    week = (datetime.now(UTC) - timedelta(days=7)).isoformat()

    def names(chosen: list[dict]) -> str:
        shown = ", ".join(r["name"] for r in chosen[:8])
        return shown + (f" and {len(chosen) - 8} more" if len(chosen) > 8 else "")

    covered = [r for r in rows if r["jobs"]]
    lines = [f"{sum(r['last'] >= week for r in covered)} of {len(rows)} VMs were backed up in the last 7 days"]
    for title, chosen in (
        ("In no job", [r for r in rows if not r["jobs"]]),
        ("Overdue", [r for r in covered if r["overdue"]]),
        ("Failed the last restore test", [r for r in rows if r["test"] and r["test"]["ok"] is False]),
    ):
        if chosen:
            lines.append(f"{title}: {names(chosen)}")
    tested = [r for r in rows if r["test"] and r["test"]["ok"] and r["test"]["time"] >= week]
    if tested:
        lines.append(f"Restore tests passed: {names(tested)}")
    for s in storages:
        if s["space"]:
            left = s["space"]["days_left"]
            text = f"{s['name']}: {s['space']['free'] / GiB:,.0f} of {s['space']['total'] / GiB:,.0f} GiB free"
            lines.append(text + (f", full in about {left} days" if left is not None and left < 365 else ""))
    return lines
