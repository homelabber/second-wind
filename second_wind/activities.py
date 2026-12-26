"""Runs backups, checks and restores in the background, records them, and starts scheduled jobs."""

from __future__ import annotations

import contextvars
import json
import logging
import queue
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .backup import Cancelled
from .errors import BackupError

log = logging.getLogger(__name__)
KEEP = 300
MAX_LOG_LINES = 2000
ACTIVE = ("queued", "running")
acting: contextvars.ContextVar = contextvars.ContextVar("acting", default="")  # who made the request being answered


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Activity:
    """One backup, restore, check or clean-up: its state, progress and log."""

    def __init__(self, kind: str, title: str, ref: str = "", by: str = "you"):
        self.id = uuid.uuid4().hex[:12]
        self.kind, self.title, self.ref, self.by = kind, title, ref, by
        self.user = acting.get()  # their name, or "" if this server started it
        self.status, self.created, self.started, self.finished = "queued", now(), None, None
        self.message = ""
        self.log: list[dict] = []
        self.progress: dict = {}
        self.warned = False
        self.told = False  # whether its alert was sent, or none was needed
        self.interrupted = False  # by the server stopping, not by a person
        self.cancel = threading.Event()

    def report(self, **update) -> None:
        """The progress callback handed to the work. Raises if the person pressed Cancel."""
        self.progress = self.progress | update
        if self.cancel.is_set():
            raise Cancelled("cancelled")

    def view(self, with_log: bool = False) -> dict:
        keys = ("id", "kind", "title", "ref", "by", "user", "status", "created", "started", "finished", "message")
        out = {k: getattr(self, k) for k in keys}
        if self.status == "running":
            out |= {"progress": self.progress, "cancelling": self.cancel.is_set()}
        return out | ({"log": self.log, "told": self.told} if with_log else {})


class LogCapture(logging.Handler):
    """Sends log lines to the activity they belong to, also from threads started with a copy of its context."""

    def __init__(self):
        super().__init__(logging.INFO)
        self.current: contextvars.ContextVar = contextvars.ContextVar("activity", default=None)

    def emit(self, record: logging.LogRecord) -> None:
        """Keep the line, up to a limit, and remember whether it was a warning."""
        activity = self.current.get()
        if activity is None:
            return
        activity.warned |= record.levelno == logging.WARNING
        if len(activity.log) < MAX_LOG_LINES:
            activity.log.append({"time": now(), "level": record.levelname.lower(), "text": record.getMessage()})


class Runner:
    """Runs activities, one at a time per lane.

    Restores have their own lane, so an urgent one doesn't wait behind a long backup. Second copies have one because
    they can take many hours, and the next backup shouldn't wait for them.
    """

    def __init__(self, state_dir: Path):
        self.folder = state_dir / "activities"
        self.folder.mkdir(parents=True, exist_ok=True)
        self.capture = LogCapture()
        logging.getLogger("second_wind").setLevel(logging.INFO)  # the activity log needs it
        logging.getLogger("second_wind").addHandler(self.capture)
        self.activities: dict[str, Activity] = {}
        self._mutex = threading.Lock()
        self.stopping = False
        self.on_finish = lambda activity: None
        self._load()
        self.lanes = {name: queue.Queue() for name in ("backup", "copy", "restore")}
        self.threads = [threading.Thread(target=self._work, args=(q,), daemon=True) for q in self.lanes.values()]
        for t in self.threads:
            t.start()

    def _load(self) -> None:
        """Read past activities. One that was running when the server stopped is marked as failed."""
        for path in self.folder.glob("*.json"):
            try:
                saved = json.loads(path.read_text(encoding="utf-8"))
                a = Activity(saved["kind"], saved["title"])
                a.told = saved["status"] not in ACTIVE  # for those saved before there were alerts
                a.__dict__.update({k: saved[k] for k in saved if k in a.__dict__})
            except (OSError, ValueError, KeyError):
                continue
            if a.status in ACTIVE:
                a.status, a.finished, a.message = "failed", now(), "The server stopped while this was running"
                self.save(a)
            self.activities[a.id] = a

    def untold(self) -> list[Activity]:
        """Finished activities whose alert never went out, because the server stopped first. Oldest first."""
        return [a for a in reversed(self.recent()) if a.status not in ACTIVE and not a.told]

    def save(self, a: Activity) -> None:
        path = self.folder / f"{a.id}.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(a.view(with_log=True)), encoding="utf-8")
        tmp.replace(path)

    def submit(self, activity: Activity, work, lane: str = "backup") -> Activity:
        """work(activity) returns (ok, message)."""
        with self._mutex:
            self.activities[activity.id] = activity
            done = sorted((a for a in self.activities.values() if a.status not in ACTIVE), key=lambda a: a.created)
            for old in done[:-KEEP]:
                del self.activities[old.id]
                (self.folder / f"{old.id}.json").unlink(missing_ok=True)
        self.save(activity)
        self.lanes[lane].put((activity, work))
        return activity

    def _work(self, lane: queue.Queue) -> None:
        """One lane's thread: runs its activities one after another, whatever happens in them."""
        while True:
            activity, work = lane.get()
            if self.stopping or activity.cancel.is_set():
                activity.status, activity.message = "cancelled", "Cancelled before it started"
            else:
                activity.status, activity.started = "running", now()
                self.save(activity)
                self.capture.current.set(activity)
                try:
                    ok, activity.message = work(activity)
                    status = "failed" if not ok else "warning" if activity.warned else "success"
                except BackupError as e:
                    activity.message, status = str(e), "failed"
                    log.error("%s", e)
                except Exception as e:
                    activity.message, status = f"{type(e).__name__}: {e}"[:300], "failed"
                    log.exception("Unexpected error")
                finally:
                    self.capture.current.set(None)
                if activity.cancel.is_set() and status == "failed":
                    status, activity.message = "cancelled", "Cancelled"
                activity.status = status
            if activity.interrupted and activity.status == "cancelled":
                activity.status, activity.message = "failed", "The server was stopped before this was finished"
            activity.finished, activity.progress = now(), {}
            try:
                self.save(activity)
            except OSError as e:
                log.error("cannot save activity: %s", e)
            if not self.stopping:  # otherwise the next start takes care of it
                try:
                    self.on_finish(activity)
                except Exception:
                    log.exception("Alert problem")
            lane.task_done()

    def recent(self) -> list[Activity]:
        with self._mutex:
            return sorted(self.activities.values(), key=lambda a: (a.created, a.id), reverse=True)

    def active(self, kind: str, ref: str) -> Activity | None:
        return next((a for a in self.recent() if a.status in ACTIVE and (a.kind, a.ref) == (kind, ref)), None)

    def shutdown(self, seconds: float = 240) -> None:
        """Cancel everything and give running work time to remove its temporary objects."""
        self.stopping = True
        for a in self.recent():
            if a.status in ACTIVE:
                a.interrupted = not a.cancel.is_set()
                a.cancel.set()
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and any(a.status in ACTIVE for a in self.recent()):
            time.sleep(0.1)
        logging.getLogger("second_wind").removeHandler(self.capture)


def _moments(schedule: dict, day: datetime) -> list[datetime]:
    """When the schedule is due on that day. "Every 6 hours" from 01:00 is 01:00, 07:00, 13:00 and 19:00."""
    if day.weekday() not in schedule["days"]:
        return []
    hour, minute = map(int, schedule["time"].split(":"))
    every = schedule.get("every") or 24
    return [day.replace(hour=h, minute=minute, second=0, microsecond=0) for h in range(hour % every, 24, every)]


def latest_due(schedule: dict, at: datetime) -> datetime:
    """The most recent moment the schedule was due, at or before `at` (naive local time)."""
    for back in range(8):
        if due := [m for m in _moments(schedule, at - timedelta(days=back)) if m <= at]:
            return due[-1]
    raise ValueError("schedule has no days")


def next_due(schedule: dict, at: datetime) -> datetime:
    """The first moment after `at` the schedule is due (naive local time)."""
    for ahead in range(8):
        if due := [m for m in _moments(schedule, at + timedelta(days=ahead)) if m > at]:
            return due[0]
    raise ValueError("schedule has no days")


class Scheduler:
    """Starts jobs and other work when due. What was missed while the server was down starts when it is back."""

    def __init__(self, settings, start_job, state_dir: Path, extra: dict[str, tuple] | None = None):
        """`extra` holds other things to start: a name that no job has, how to get the schedule, and what to call."""
        self.settings, self.start_job, self.extra = settings, start_job, extra or {}
        self.path = state_dir / "schedule.json"
        try:
            self.seen: dict[str, dict] = json.loads(self.path.read_text())
        except (OSError, ValueError):
            self.seen = {}

    def tick(self, at: datetime | None = None) -> None:
        """Start every job that became due since the last look."""
        at = at or datetime.now()
        before = json.dumps(self.seen)
        jobs = self.settings.get("jobs") | {k: {"schedule": schedule()} for k, (schedule, _) in self.extra.items()}
        self.seen = {i: s for i, s in self.seen.items() if i in jobs}
        for job_id, job in jobs.items():
            schedule = job["schedule"]
            if not schedule:
                self.seen.pop(job_id, None)
                continue
            due = latest_due(schedule, at).isoformat()
            seen = self.seen.get(job_id)
            self.seen[job_id] = {"schedule": schedule, "due": due}
            # A new or edited schedule starts counting from now.
            if seen and seen["schedule"] == schedule and due > seen["due"]:
                if job_id in self.extra:
                    self.extra[job_id][1]("schedule")
                else:
                    self.start_job(job_id, "schedule")
        if json.dumps(self.seen) != before:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.seen))
            tmp.replace(self.path)

    def run(self) -> None:
        """Look every few seconds, forever. An error in one round must not end the schedule."""
        while True:
            try:
                self.tick()
            except Exception:
                log.exception("Scheduler problem")
            time.sleep(15)
