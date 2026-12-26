"""Where bytes live: an SMB share (Synology), a local folder, or an Azure container."""

from __future__ import annotations

import errno
import logging
import os
import re
import stat
import threading
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .errors import BackupError, Unreadable

log = logging.getLogger(__name__)

TMP_PREFIX = ".tmp-"
MAX_FILE = 16 * 1024 * 1024  # for everything but bulk data; real summaries take a few KiB


def too_large(name: str) -> Unreadable:
    return Unreadable(f"{name} is larger than anything this program writes")


class Storage:
    """What every kind of storage can be asked, with the answers of one that has nothing special to offer."""

    lock_days = 0  # how long new files can't be deleted by anyone

    def space(self) -> tuple[int, int] | None:
        """Free and total bytes, or None if there is no limit to speak of."""
        return None

    def protection_problem(self) -> str:
        """What is wrong with the protection against deletion the person asked for, or nothing."""
        return ""

    def protect(self, names: set[str], progress=lambda **_: None) -> int:
        """Lock files that exist already for as long as new ones. Returns how many needed it."""
        return 0


class DirectoryStorage(Storage):
    """A folder on this server, or anything mounted there.

    Someone else may be able to write to it, for instance through a network share. So links are never followed out
    of the folder: they could make clean-up delete, or a backup overwrite, this server's own files.
    """

    def __init__(self, root: str | Path):
        self.root = Path(root)

    def __str__(self) -> str:
        return str(self.root)

    def space(self) -> tuple[int, int]:
        info = os.statvfs(self.root)
        return info.f_bavail * info.f_frsize, info.f_blocks * info.f_frsize

    def _at(self, name: str) -> Path:
        """The path of a file, making sure that the folder it is in really lies inside the storage."""
        path = self.root / name
        if not path.parent.resolve().is_relative_to(self.root.resolve()):
            raise Unreadable(f"{path.parent} is a link that leads out of the storage")
        return path

    def read(self, name: str, limit: int = MAX_FILE) -> bytes:
        """Raises FileNotFoundError, or Unreadable for anything but a normal file of a sensible size."""
        try:
            # Without O_NONBLOCK, opening a pipe would wait forever.
            fd = os.open(self._at(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.ENXIO):  # a link, or a socket
                raise Unreadable(f"{name} is not a normal file") from e
            raise
        with open(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise Unreadable(f"{name} is not a normal file")
            data = f.read(limit + 1)
        if len(data) > limit:
            raise too_large(name)
        return data

    def write(self, name: str, data: bytes) -> None:
        """Write atomically, so a crash never leaves a partial file under its real name."""
        path = self._at(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.parent / f"{TMP_PREFIX}{uuid.uuid4().hex}"
        try:
            with open(tmp, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    def create(self, name: str, data: bytes) -> bool:
        """Create only if absent. Returns False if it already exists."""
        path = self._at(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(path, "xb") as f:
                f.write(data)
        except FileExistsError:
            return False
        return True

    def list(self, prefix: str) -> Iterator[str]:
        """All files below a folder, leaving out unfinished ones."""

        def fail(e: OSError):
            # A listing that silently skips a folder could make prune delete live data.
            if not isinstance(e, FileNotFoundError) or Path(e.filename) != base:
                raise e

        base = self._at(f"{prefix}/x").parent
        for folder, _, files in os.walk(base, onerror=fail):
            rel = Path(folder).relative_to(self.root)
            for f in files:
                if not f.startswith(TMP_PREFIX):
                    yield (rel / f).as_posix()

    def delete(self, name: str) -> None:
        self._at(name).unlink(missing_ok=True)

    def delete_leftovers(self) -> None:
        for folder, _, files in os.walk(self.root):  # doesn't follow links
            for f in files:
                if f.startswith(TMP_PREFIX):
                    (Path(folder) / f).unlink(missing_ok=True)


class SmbStorage(Storage):
    """An SMB share, reached directly: nothing has to be mounted."""

    ATTEMPTS = 4
    IN_USE = 0xC0000043  # STATUS_SHARING_VIOLATION
    AT_ONCE = 8  # requests under way, however many VMs are backed up at the same time
    PATIENCE = 20  # tries when the server allows no more requests for now
    SNAPSHOTS = "#snapshot"  # where Synology shows them, if "Make snapshot visible" is on for the shared folder

    def __init__(
        self,
        server: str,
        share: str,
        folder: str,
        username: str,
        password: str,
        port: int = 445,
        snapshot_days: int = 0,
    ):
        self.server, self.snapshot_days = server, snapshot_days
        self.top = f"\\\\{server}\\" + share.strip("/\\")
        self.label = "/".join(p for p in (f"//{server}", share.strip("/\\"), folder.strip("/\\")) if p)
        self.root = self.label.replace("/", "\\")
        self._login = {"username": username, "password": password, "port": port}
        self._cache: dict = {}
        self._mutex = threading.Lock()
        self._slots = threading.BoundedSemaphore(self.AT_ONCE)

    def __str__(self) -> str:
        return self.label

    def space(self) -> tuple[int, int]:
        import smbclient

        info = self._run(lambda kw: smbclient.stat_volume(self.root, **kw))
        return info.caller_available_size, info.total_size

    def snapshots(self) -> list[datetime]:
        """When the shared folder's snapshots were taken, from names such as GMT+01-2026.03.16-00.00.01."""
        import smbclient

        found = self._run(lambda kw: [e.name for e in smbclient.scandir(f"{self.top}\\{self.SNAPSHOTS}", **kw)])
        moments = []
        for name in found:
            if m := re.search(r"(?:GMT([+-]\d{1,2}))?-?(\d{4})\.(\d\d)\.(\d\d)-(\d\d)\.(\d\d)\.(\d\d)", name):
                with suppress(ValueError):
                    moment = datetime(*map(int, m.groups()[1:]), tzinfo=UTC)
                    moments.append(moment - timedelta(hours=int(m[1] or 0)))
        return moments

    def protection_problem(self) -> str:
        if not self.snapshot_days:
            return ""
        try:
            moments = self.snapshots()
        except (BackupError, OSError):
            return (
                f"The snapshots of {self.label} can't be seen. On the Synology, open Snapshot Replication, choose the "
                'shared folder, and turn on "Make snapshot visible" in its settings'
            )
        newest = max(moments, default=None)
        if newest and newest > datetime.now(UTC) - timedelta(days=self.snapshot_days):
            return ""
        last = f"the newest is from {newest:%Y-%m-%d}" if newest else "there are none"
        return f"The Synology is not taking snapshots of {self.label} as it should: {last}"

    def _path(self, name: str) -> str:
        return f"{self.root}\\{name}".replace("/", "\\").rstrip("\\")

    def _connect(self) -> dict:
        """The arguments every smbclient call needs. Signs in first if there is no connection."""
        import smbclient

        with self._mutex:
            if not self._cache:
                cache: dict = {}
                smbclient.register_session(
                    self.server, connection_cache=cache, encrypt=True, connection_timeout=20, **self._login
                )
                self._cache = cache
            return self._login | {"connection_cache": self._cache}

    def _run(self, action):
        """Run action(connection arguments), reconnecting if the connection was lost."""
        from smbprotocol.exceptions import LogonFailure, SMBException, SMBOSError

        attempt, busy = 1, 0
        while True:
            kw = None
            try:
                kw = self._connect()
                with self._slots:
                    return action(kw)
            except LogonFailure as e:
                raise BackupError(f"{self.server} rejected the user name or password") from e
            except SMBOSError as e:
                # The server answered, so this is about the file, not the connection.
                if e.ntstatus == self.IN_USE and attempt < self.ATTEMPTS:
                    time.sleep(0.2 * 2**attempt)  # e.g. the server is still closing it, or a virus scanner reads it
                    attempt += 1
                    continue
                kind = {errno.ENOENT: FileNotFoundError, errno.EEXIST: FileExistsError}.get(e.errno, OSError)
                raise kind(e.errno, e.strerror, self.label) from e
            except (SMBException, OSError, ValueError) as e:
                if "encryption is required" in str(e):
                    raise BackupError(f"{self.server} does not support SMB3 encryption; enable SMB3 on it") from e
                if "credits are available" in str(e) and busy < self.PATIENCE:
                    # The server limits how much may be under way at once. The connection itself is fine.
                    busy += 1
                    time.sleep(min(2.0, 0.05 * 2**busy))
                    continue
                if attempt == self.ATTEMPTS:
                    raise BackupError(f"cannot reach {self.label}: {e}") from e
                log.info("Connection to %s was lost (%s), reconnecting", self.server, e)
                with self._mutex:
                    if kw is None or self._cache is kw["connection_cache"]:
                        self._cache = {}
                time.sleep(0.5 * 2**attempt)
                attempt += 1

    def read(self, name: str, limit: int = MAX_FILE) -> bytes:
        import smbclient

        def action(kw):
            with smbclient.open_file(self._path(name), mode="rb", share_access="r", **kw) as f:
                return f.read(limit + 1)

        data = self._run(action)
        if len(data) > limit:
            raise too_large(name)
        return data

    def _put(self, name: str, data: bytes, mode: str, kw: dict) -> None:
        """Write a file, creating its folder only if that turns out to be missing."""
        import smbclient

        try:
            f = smbclient.open_file(self._path(name), mode=mode, **kw)
        except OSError as e:
            if e.errno != errno.ENOENT:
                raise
            smbclient.makedirs(self._path(name.rpartition("/")[0]), exist_ok=True, **kw)
            f = smbclient.open_file(self._path(name), mode=mode, **kw)
        with f:
            f.write(data)

    def write(self, name: str, data: bytes) -> None:
        import smbclient

        folder, _, _ = name.rpartition("/")

        def action(kw):
            tmp = f"{folder}/{TMP_PREFIX}{uuid.uuid4().hex}".lstrip("/")
            self._put(tmp, data, "wb", kw)
            smbclient.replace(self._path(tmp), self._path(name), **kw)

        self._run(action)

    def create(self, name: str, data: bytes) -> bool:
        try:
            self._run(lambda kw: self._put(name, data, "xb", kw))
        except FileExistsError:
            return False
        return True

    def _scan(self, folder: str) -> list[tuple[str, bool]]:
        import smbclient

        return self._run(
            lambda kw: [
                (f"{folder}/{e.name}".lstrip("/"), e.is_dir()) for e in smbclient.scandir(self._path(folder), **kw)
            ]
        )

    def _walk(self, folder: str) -> Iterator[str]:
        """All files below a folder, unfinished ones included. Not recursive, so deep nesting can't stop it."""
        folders = [folder]
        while folders:
            for name, is_dir in self._scan(folders.pop()):
                if is_dir:
                    folders.append(name)
                else:
                    yield name

    def list(self, prefix: str) -> Iterator[str]:
        try:
            self._scan(prefix)
        except FileNotFoundError:
            return
        for name in self._walk(prefix):
            if not name.rpartition("/")[2].startswith(TMP_PREFIX):
                yield name

    def delete(self, name: str) -> None:
        import smbclient

        with suppress(FileNotFoundError):
            self._run(lambda kw: smbclient.remove(self._path(name), **kw))

    def delete_leftovers(self) -> None:
        for name in list(self._walk("")):
            if name.rpartition("/")[2].startswith(TMP_PREFIX):
                try:
                    self.delete(name)
                except OSError as e:  # the server may hold on to one until an old connection ends
                    log.info("An unfinished file stays until next time: %s", e)


class AzureStorage(Storage):
    """A container in Azure Blob Storage. Uploads there are atomic by themselves.

    With lock_days, every file gets a time-based lock that nobody can shorten or remove, the owner included.
    Azure then never really deletes or overwrites it before that: it keeps the previous version. Those stay until
    their lock has run out; recover() in repository.py brings them back, delete_leftovers() clears them away.
    """

    TIERS = ("Hot", "Cool", "Cold")  # Archive can't be read back without hours of rehydration
    SPARE_DAYS = 7  # locks last this much longer, so that not every run has to renew the lock of every block
    LOCKED = ("chunks/", "maps/", "backups/")

    def __init__(self, container_client, prefix: str = "", tier: str = "Cool", lock_days: int | None = None):
        from azure.storage.blob import StandardBlobTier

        if tier not in self.TIERS:
            raise BackupError(f"Azure tier must be one of {', '.join(self.TIERS)}")
        self.client = container_client
        self.prefix = prefix.strip("/") + "/" if prefix.strip("/") else ""
        self.tier = StandardBlobTier(tier)
        self.lock_days = lock_days or 0
        self.versioned = lock_days is not None  # locks were on at some time, so there may be old versions

    def __str__(self) -> str:
        return f"{self.client.container_name}/{self.prefix}"

    def _upload(self, name: str, data: bytes, overwrite: bool) -> None:
        # Only bulk data goes to the cooler tier; metadata is read on every run.
        extra = {"standard_blob_tier": self.tier} if name.startswith("chunks/") else {}
        if self.lock_days and name.startswith(self.LOCKED):
            extra["immutability_policy"] = self._policy()
        self.client.upload_blob(self.prefix + name, data, overwrite=overwrite, **extra)

    def _policy(self):
        from azure.storage.blob import ImmutabilityPolicy

        until = datetime.now(UTC) + timedelta(days=self.lock_days + self.SPARE_DAYS)
        return ImmutabilityPolicy(expiry_time=until.replace(microsecond=0), policy_mode="Locked")

    def check_locks(self) -> None:
        """Make sure this container can lock files and we may do it. Raises BackupError with what to change."""
        from azure.core.exceptions import AzureError
        from azure.storage.blob import ImmutabilityPolicy

        how = (
            "Locking files needs a container with version-level immutability support, which is chosen when the "
            "container is created, and an account or SAS token that may set immutability policies"
        )
        blob = self.client.get_blob_client(f"{self.prefix}lock-test")
        try:
            if not self.client.get_container_properties().immutable_storage_with_versioning_enabled:
                raise BackupError(how)
            until = datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=2)
            blob.upload_blob(b"", overwrite=True)
            blob.set_immutability_policy(ImmutabilityPolicy(expiry_time=until, policy_mode="Unlocked"))
            blob.delete_immutability_policy()
            blob.delete_blob()
        except AzureError as e:
            raise BackupError(f"{how}. Azure said: {str(e).splitlines()[0][:200]}") from e

    def protect(self, names: set[str], progress=lambda **_: None) -> int:
        """Renew locks that would run out within lock_days. New backups also use blocks that were there before."""
        if not self.lock_days:
            return 0
        enough = datetime.now(UTC) + timedelta(days=self.lock_days)
        wanted = {self.prefix + n for n in names}
        short = []
        for top in self.LOCKED:
            for b in self.client.list_blobs(name_starts_with=self.prefix + top, include=["immutabilitypolicy"]):
                until = getattr(b.immutability_policy, "expiry_time", None)
                if b.name in wanted and (not until or until < enough):
                    short.append(b.name)
        policy = self._policy()

        def renew(name: str) -> None:
            self.client.get_blob_client(name).set_immutability_policy(policy)

        with ThreadPoolExecutor(16) as pool:
            for n, _ in enumerate(pool.map(renew, short), 1):
                progress(step="Locking files against deletion", done=n, total=len(short), unit="files")
        return len(short)

    def history(self) -> dict[str, list[tuple[str, bool]]]:
        """Files that were deleted or overwritten, with their versions: newest first, and whether each is current."""
        found: dict[str, list] = {}
        for top in self.LOCKED:
            for b in self.client.list_blobs(name_starts_with=self.prefix + top, include=["versions"]):
                found.setdefault(b.name[len(self.prefix) :], []).append((b.version_id, bool(b.is_current_version)))
        return {
            n: sorted(v, key=lambda x: x[0], reverse=True)
            for n, v in found.items()
            if len(v) > 1 or not any(current for _, current in v)
        }

    def read(self, name: str, limit: int = MAX_FILE, version: str | None = None) -> bytes:
        from azure.core.exceptions import ResourceNotFoundError

        try:
            chosen = {"version_id": version} if version else {}
            blob = self.client.download_blob(self.prefix + name, **chosen)
            if blob.size > limit:
                raise too_large(name)
            return blob.readall()
        except ResourceNotFoundError as e:
            raise FileNotFoundError(name) from e

    def write(self, name: str, data: bytes) -> None:
        self._upload(name, data, overwrite=True)

    def create(self, name: str, data: bytes) -> bool:
        from azure.core.exceptions import ResourceExistsError

        try:
            self._upload(name, data, overwrite=False)
        except ResourceExistsError:
            return False
        return True

    def list(self, prefix: str) -> Iterator[str]:
        for name in self.client.list_blob_names(name_starts_with=self.prefix + prefix + "/"):
            yield name[len(self.prefix) :]

    def delete(self, name: str) -> None:
        from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError

        try:
            self.client.delete_blob(self.prefix + name)
        except ResourceNotFoundError:
            pass
        except ResourceExistsError as e:  # what the library makes of a conflict
            if e.error_code != "BlobImmutableDueToPolicy":
                raise
            log.info("%s is still locked against deletion", name)

    def delete_leftovers(self) -> None:
        """Uncommitted uploads expire on their own. Old versions don't; remove those whose lock has run out."""
        if not self.versioned:
            return
        now, stuck = datetime.now(UTC), 0
        for b in self.client.list_blobs(name_starts_with=self.prefix, include=["versions", "immutabilitypolicy"]):
            until = getattr(b.immutability_policy, "expiry_time", None)
            if b.is_current_version or (until and until > now):
                continue
            try:
                self.client.get_blob_client(b.name, version_id=b.version_id).delete_blob()
            except Exception:  # one that can't be removed yet must not stop the backups
                stuck += 1
        if stuck:
            log.info("%d old versions in Azure could not be removed yet", stuck)


def open_storage(cfg: dict):
    """The storage described by a checked settings entry."""
    kind = cfg.get("type")
    if kind == "smb":
        return SmbStorage(
            cfg["server"],
            cfg["share"],
            cfg.get("folder", ""),
            cfg["username"],
            cfg["password"],
            snapshot_days=cfg.get("snapshot_days", 0),
        )
    if kind == "directory":
        return DirectoryStorage(cfg["path"])
    if kind == "azure":
        from azure.identity import DefaultAzureCredential
        from azure.storage.blob import ContainerClient

        if cfg.get("connection_string"):
            client = ContainerClient.from_connection_string(cfg["connection_string"], cfg["container"])
        else:
            client = ContainerClient(
                cfg["account_url"], cfg["container"], credential=cfg.get("sas_token") or DefaultAzureCredential()
            )
        return AzureStorage(client, cfg.get("prefix", ""), cfg.get("tier") or "Cool", cfg.get("lock_days"))
    raise BackupError(f"unknown storage type {kind!r}")
