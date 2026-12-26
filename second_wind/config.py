"""Settings, edited in the web interface and kept in <state dir>/settings.json (readable only by us)."""

from __future__ import annotations

import copy
import json
import os
import re
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .errors import BackupError

RETENTION_KEYS = ("last", "daily", "weekly", "monthly")
SECRETS = ("password", "client_secret", "api_key", "connection_string", "sas_token", "data_key")
HOURS = (0, 1, 2, 3, 4, 6, 8, 12)  # between runs on a day; 0 is a single one
STORAGE_FIELDS = {  # type: (required, optional)
    "smb": (("server", "share", "username", "password"), ("folder",)),
    "directory": (("path",), ()),
    "azure": (("container",), ("account_url", "sas_token", "connection_string", "prefix", "tier")),
}


@dataclass
class Nutanix:
    """How to reach and sign in to Prism Central."""

    host: str
    port: int = 9440
    username: str = ""
    password: str = field(default="", repr=False)
    api_key: str = field(default="", repr=False)
    trusted_certificates: dict[str, str] = field(default_factory=dict)
    api_version: str = "v4.0"
    task_timeout_minutes: int = 240


@dataclass
class Job:
    """What to back up, where to, when, and how long to keep it."""

    name: str
    vms: list[str]
    repository: str
    consistency: str = "crash"
    retention: dict[str, int] = field(default_factory=dict)
    schedule: dict | None = None  # {"time": "01:00", "days": [0..6], "every": 0}, Monday is 0, every is in hours
    full_read: int = 7  # days after which whole disks are read again, instead of only the changes; 0 is always
    categories: list[dict] = field(default_factory=list)  # {"id", "name"}: VMs with one of them belong to the job too
    vms_at_once: int = 1
    retries: int = 0  # how often a VM that failed is tried again in the same run
    stop_at: str = ""  # a time such as "06:00" after which a run starts no more VMs
    copy: dict | None = None  # {"repository", "retention"}: where a second copy of every backup goes
    id: str = ""


class SettingsError(BackupError):
    """The person entered something that can't work."""


def text(value, label: str, limit: int = 300) -> str:
    """A required, single-line text from the person, or a SettingsError naming the field."""
    value = value.strip() if isinstance(value, str) else ""
    if not value:
        raise SettingsError(f"{label} is missing")
    if len(value) > limit or any(ord(c) < 32 for c in value):
        raise SettingsError(f"{label} is not valid")
    return value


def whole(value, label: str, low: int, high: int) -> int:
    """A whole number within limits, or a SettingsError naming the field."""
    if type(value) is not int or not low <= value <= high:
        raise SettingsError(f"{label} must be a whole number from {low} to {high}")
    return value


def host_name(value) -> str:
    """A plain host name or IPv4 address, so that nothing else can be smuggled into a URL."""
    host = text(value, "Address", 253)
    if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        raise SettingsError("Address must be a host name or IPv4 address, without https:// or a port")
    return host


def host_and_port(value) -> str:
    """An address in the form name:port."""
    host, _, port = text(value, "Address").rpartition(":")
    if not host or not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) < 65536:
        raise SettingsError("Enter the address as name:port")
    return f"{host_name(host)}:{int(port)}"


def check_nutanix(new: dict, old: dict) -> dict:
    """Validate the connection form. `old` supplies saved secrets the person left empty."""
    host = host_name(new.get("host"))
    port = whole(new.get("port", 9440), "Port", 1, 65535)
    result = {
        "host": host,
        "port": port,
        "username": "",
        "password": "",
        "api_key": "",
        "trusted_certificates": old.get("trusted_certificates", {}),
    }
    same = (host, port) == (old.get("host"), old.get("port"))
    if new.get("auth") == "api_key":
        result["api_key"] = new.get("api_key") or (old.get("api_key") if same else "")
        text(result["api_key"], "API key" if same else "API key for the new address", 2000)
    else:
        result["username"] = text(new.get("username"), "User name")
        # A saved password is never sent to an address it wasn't entered for.
        keep = same and result["username"] == old.get("username")
        result["password"] = new.get("password") or (old.get("password") if keep else "")
        if not result["password"]:
            raise SettingsError("Enter the password")
    return result


def check_storage(new: dict, old: dict) -> dict:
    """Validate the storage form.

    Saved secrets are only reused for the server they were entered for; otherwise changing the address would send
    them to someone else.
    """
    kind = new.get("type")
    if kind not in STORAGE_FIELDS:
        raise SettingsError("Choose a storage type")
    required, optional = STORAGE_FIELDS[kind]
    result = {"name": text(new.get("name"), "Name", 60), "type": kind}
    target = {"smb": ("server", "username"), "azure": ("account_url",), "directory": ()}[kind]
    same = old.get("type") == kind and all((new.get(k) or "") == (old.get(k) or "") for k in target)
    for key in required + optional:
        value = new.get(key) or (old.get(key) if key in SECRETS and same else "")
        if key in SECRETS:
            if key in required and not value:
                raise SettingsError("Enter the password")
        elif value or key in required:
            value = text(value, key.replace("_", " ").capitalize())
        if value:
            result[key] = value
    if kind == "smb":
        result["server"] = result["server"].strip("/\\")
        if re.search(r'[\\/:*?"<>|]', result["share"]) or re.search(r'[:*?"<>|]|\.\.', result.get("folder", "")):
            raise SettingsError("The share or folder name is not valid")
    if kind == "directory" and not Path(result["path"]).is_absolute():
        raise SettingsError("The folder must be a full path, starting with /")
    if kind == "azure":
        auth = new.get("auth")
        for key, needed in (("connection_string", "connection_string"), ("sas_token", "sas")):
            if auth != needed:
                result.pop(key, None)
            elif not result.get(key):
                raise SettingsError(f"Enter the {'connection string' if key == 'connection_string' else 'SAS token'}")
        if re.search(r"(Protocol|Endpoint)\s*=\s*http(;|:|\s|$)", result.get("connection_string", ""), re.IGNORECASE):
            raise SettingsError("The connection string must use https")
        if auth != "connection_string" and not result.get("account_url", "").startswith("https://"):
            raise SettingsError("The account address must start with https://")
        if result.setdefault("tier", "Cool") not in ("Hot", "Cool", "Cold"):
            raise SettingsError("The tier must be Hot, Cool or Cold")
        days = whole(new.get("lock_days") or 0, "Days that files are locked", 0, 365)
        if days or "lock_days" in old:  # kept as 0, because old versions still have to be cleared away
            result["lock_days"] = days
    if kind == "smb" and (days := whole(new.get("snapshot_days") or 0, "Days between snapshots", 0, 60)):
        result["snapshot_days"] = days
    return result


def email_address(value, label: str) -> str:
    """A bare address, so that nothing else can get into the headers of a message."""
    value = text(value, label, 254)
    if not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+", value):
        raise SettingsError(f"{label}: {value} is not an email address")
    return value


def check_alerts(new: dict, old: dict) -> dict:
    """Validate the alert form. Saved secrets are only reused for the server they were entered for."""
    when = new.get("when")
    if when not in ("off", "failed", "warning", "all"):
        raise SettingsError("Choose when to send alerts")
    result: dict = {"when": when, "email": None, "chat": None, "report": when != "off" and new.get("report") is True}
    if when == "off":
        return result
    if isinstance(mail := new.get("email"), dict):
        before = old.get("email") or {}
        to = [t for t in re.split(r"[,;\s]+", str(mail.get("to") or "")) if t]
        if not 1 <= len(to) <= 20:
            raise SettingsError("Enter between 1 and 20 recipients")
        email = {
            "server": host_name(mail.get("server")),
            "port": whole(mail.get("port"), "Port", 1, 65535),
            "security": mail.get("security"),
            "sender": email_address(mail.get("sender"), "Sender"),
            "to": [email_address(t, "Recipients") for t in to],
            "username": text(mail["username"], "User name") if mail.get("username") else "",
            "password": "",
        }
        if email["security"] not in ("starttls", "tls", "none"):
            raise SettingsError("Choose how the connection is encrypted")
        if email["username"]:
            if email["security"] == "none":
                raise SettingsError(
                    "Signing in needs an encrypted connection, or the password could be read on the way"
                )
            same = all(email[k] == before.get(k) for k in ("server", "port", "username"))
            email["password"] = mail.get("password") or (before.get("password") if same else "")
            if not email["password"]:
                raise SettingsError("Enter the password for the mail server")
            text(email["password"], "Password", 1000)
        result["email"] = email
    if isinstance(chat := new.get("chat"), dict):
        kind, before = chat.get("kind"), old.get("chat") or {}
        if kind not in ("teams", "slack"):
            raise SettingsError("Choose Teams or Slack")
        url = chat.get("url") or (before.get("url") if before.get("kind") == kind else "")
        url = text(url, "Webhook address", 2000)
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[!-~]*", url):
            raise SettingsError("The webhook address must start with https:// and be copied completely")
        result["chat"] = {"kind": kind, "url": url}
    if not result["email"] and not result["chat"]:
        raise SettingsError("Choose email, chat or both")
    return result


def clock_time(value, label: str) -> str:
    """A time of day such as 06:30."""
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(value)):
        raise SettingsError(f"Enter a time for {label}")
    return value


def check_schedule(schedule) -> dict:
    """When something runs by itself."""
    if not isinstance(schedule, dict):
        raise SettingsError("Enter a time for the schedule")
    days, every = schedule.get("days"), schedule.get("every", 0)
    at = clock_time(schedule.get("time"), "the schedule")
    if not isinstance(days, list) or not days or any(type(d) is not int or d not in range(7) for d in days):
        raise SettingsError("Choose at least one day for the schedule")
    if type(every) is not int or every not in HOURS:
        raise SettingsError("Choose how often the job runs")
    return {"time": at, "days": sorted(set(days))} | ({"every": every} if every else {})


def check_retention(rules) -> dict:
    """How many backups to keep. Empty means all."""
    retention = {}
    for key, n in (rules or {}).items():
        if key not in RETENTION_KEYS:
            raise SettingsError("Unknown retention rule")
        if whole(n, f"Retention ({key})", 0, 1000):
            retention[key] = n
    return retention


def check_limits(new: dict) -> dict:
    """The speed limit, for all day or for certain hours."""
    speed = whole(new.get("mbps"), "Speed", 0, 100_000)
    if not speed or not new.get("start"):
        return {"mbps": speed, "start": "", "end": ""}
    start, end = clock_time(new["start"], "the start"), clock_time(new.get("end"), "the end")
    if start == end:
        raise SettingsError("The hours must start and end at different times")
    return {"mbps": speed, "start": start, "end": end}


def check_tests(new: dict) -> dict:
    """Automatic restore tests."""
    if new.get("on") is not True:
        return {"schedule": None, "max_gb": 200, "minutes": 5}
    return {
        "schedule": check_schedule(new.get("schedule")),
        "max_gb": whole(new.get("max_gb"), "Largest VM", 1, 100_000),
        "minutes": whole(new.get("minutes"), "Minutes", 1, 60),
    }


def check_job(new: dict, repositories: dict) -> dict:
    """Validate the job form."""
    vms, categories = new.get("vms") or [], new.get("categories") or []
    if not isinstance(vms, list) or not isinstance(categories, list) or not (vms or categories):
        raise SettingsError("Choose at least one VM")
    if not all(isinstance(c, dict) for c in categories):
        raise SettingsError("The request was not understood")
    if new.get("repository") not in repositories:
        raise SettingsError("Choose where to store the backups")
    if new.get("consistency", "crash") not in ("crash", "application"):
        raise SettingsError("Choose a consistency level")
    if type(full_read := new.get("full_read", 7)) is not int or full_read not in (0, 7, 30):
        raise SettingsError("Choose how often to read whole disks")
    if (second := new.get("copy")) is not None:
        if not isinstance(second, dict) or second.get("repository") not in repositories:
            raise SettingsError("Choose where the second copy goes")
        if second["repository"] == new["repository"]:
            raise SettingsError("The second copy needs another storage than the backups themselves")
        second = {"repository": second["repository"], "retention": check_retention(second.get("retention"))}
    schedule = new.get("schedule")
    return {
        "name": text(new.get("name"), "Name", 60),
        "vms": sorted({text(v, "VM name") for v in vms}),
        "repository": new["repository"],
        "consistency": new.get("consistency", "crash"),
        "retention": check_retention(new.get("retention")),
        "full_read": full_read,
        "schedule": None if schedule is None else check_schedule(schedule),
        "categories": [
            {"id": text(c.get("id"), "Category", 60), "name": text(c.get("name"), "Category")} for c in categories
        ],
        "vms_at_once": whole(new.get("vms_at_once", 1), "VMs at the same time", 1, 8),
        "retries": whole(new.get("retries", 2), "Retries", 0, 5),
        "stop_at": clock_time(new["stop_at"], "the end of the backup window") if new.get("stop_at") else "",
        "copy": second,
    }


class Settings:
    """Everything the person has set up. Thread-safe; every change is written to disk before it counts."""

    EMPTY = {
        "nutanix": {},
        "repositories": {},
        "jobs": {},
        "restore": {"host": "", "port": 8080},
        "admin": {},  # reset: someone on this server asked for a new password
        "sso": {},  # authentik and entra: issuer, client_id, client_secret, address, and the group for each role
        "users": {},  # id: name, role, password_hash, and with two-factor sign-in also totp, totp_step and codes;
        # from authentik or Entra: name, role, and in sso who they are there. They have no password here.
        # when: "" (not decided), "off", "failed", "warning" or "all"
        "alerts": {"when": "", "email": None, "chat": None},
        "appearance": {"cthulhu": True},
        "limits": {"mbps": 0, "start": "", "end": ""},  # reading from Nutanix and writing second copies
        "tests": {"schedule": None, "max_gb": 200, "minutes": 5},  # automatic restore tests
        "server": {"id": ""},  # tells copies of these settings on a storage apart from those of other servers
        # Recovery keys as text, the current one first. used: it has signed backups. saved: the person wrote them down.
        # accepted: fingerprints trusted without a valid signature. retired: hashes of replaced keys, never taken again.
        "signing": {"keys": [], "used": False, "saved": False, "accepted": [], "retired": []},
    }

    def __init__(self, state_dir: str | Path):
        self.state_dir = Path(state_dir)
        self.path = self.state_dir / "settings.json"
        self._mutex = threading.RLock()
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            saved = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}
        except (OSError, ValueError) as e:
            raise BackupError(f"cannot read {self.path}: {e}") from e
        self._data = copy.deepcopy(self.EMPTY) | saved

    def get(self, section: str) -> dict:
        with self._mutex:
            return copy.deepcopy(self._data[section])

    def change(self, action):
        """Call action(data), then save. If it raises, nothing changes."""
        with self._mutex:
            data = copy.deepcopy(self._data)
            result = action(data)
            tmp = self.path.with_suffix(".tmp")
            tmp.unlink(missing_ok=True)
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
                json.dump(data, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            tmp.replace(self.path)
            self._data = data
            return result

    def nutanix(self) -> Nutanix:
        saved = self.get("nutanix")
        if not saved.get("host"):
            raise SettingsError("Nutanix is not connected yet")
        return Nutanix(**saved)

    def job(self, job_id: str) -> Job:
        saved = self.get("jobs").get(job_id)
        if not saved:
            raise SettingsError("That job no longer exists")
        return Job(**({"retries": 2} | saved), id=job_id)  # jobs from before there were retries get them too

    def save_job(self, job_id: str | None, new: dict) -> str:
        """Create a job, or replace the one with this id. Returns its id."""

        def action(data):
            if job_id and job_id not in data["jobs"]:
                raise SettingsError("That job no longer exists")
            job = check_job(new, data["repositories"])
            if any(j["name"] == job["name"] for i, j in data["jobs"].items() if i != job_id):
                raise SettingsError("Another job already has that name")
            key = job_id or uuid.uuid4().hex[:8]
            data["jobs"][key] = job
            return key

        return self.change(action)

    def delete_repository(self, repo_id: str) -> None:
        """Forget a storage. Its backups stay where they are."""

        def action(data):
            users = [
                j["name"]
                for j in data["jobs"].values()
                if repo_id in (j["repository"], (j.get("copy") or {}).get("repository"))
            ]
            if users:
                raise SettingsError(f"Still used by {', '.join(users)}")
            data["repositories"].pop(repo_id, None)

        self.change(action)


def public(section: dict) -> dict:
    """A copy without secrets; `has_<secret>` says whether one is saved."""
    return {k: v for k, v in section.items() if k not in SECRETS} | {
        f"has_{k}": True for k in SECRETS if section.get(k)
    }
